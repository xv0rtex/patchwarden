"""Panel web del vigilante.

Páginas: resumen, vulnerabilidades, componentes, correcciones (planes de Claude), detalle de
cada plan (aprobar / rechazar / aplicar / revertir) y modo mantenimiento.

Acceso: cuenta única con login (usuarios.py). Sin cuenta, todo lleva a /configuracion-inicial,
que pide el código de un solo uso del log. Cada formulario POST lleva el token CSRF de la sesión.
[panel] token, si se configura, es un token de API para scripts (cabecera X-Token o campo «token»).
"""
from __future__ import annotations

import datetime as dt
import functools
import hmac
import ipaddress
import json
import logging
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import api_agente, claude, compatibilidad, consumo, panel_ajustes
from . import vista as V
from .ajustes import Ajustes, ErrorAjuste
from .equipos_remotos import ErrorEquipo
from .usuarios import Cuenta, ErrorCuenta
from .modelo import ORDEN_SEVERIDAD
from .planes import aprobados, pendientes
from .versiones import comparar

log = logging.getLogger("vigilante.panel")
E = V.E
TRANSITORIOS = {"analizando", "verificando", "aplicando"}


def _cookie(cabeceras, nombre):
    for trozo in (cabeceras.get("Cookie") or "").split(";"):
        k, _, v = trozo.strip().partition("=")
        if k == nombre:
            return v
    return ""


def _hora(iso: str | None) -> str:
    """'2026-10-27T09:11:27' -> '27/10 09:11'."""
    try:
        d = dt.datetime.fromisoformat(iso)
        return d.strftime("%d/%m %H:%M")
    except (TypeError, ValueError):
        return iso or "—"


def _dia(iso) -> str:
    """'2026-04-30' -> '30/04/2026'."""
    try:
        return dt.date.fromisoformat(str(iso)).strftime("%d/%m/%Y")
    except ValueError:
        return str(iso or "—")


def estado_verificacion_cambio(plan, c) -> tuple[str, str]:
    """(texto, tono) del resultado de verificación de un cambio concreto."""
    ver = plan.get("verificacion") or {}
    if c["n"] not in (ver.get("cambios_verificados") or []):
        return "Fuera de la última verificación (solo se verificó lo aprobado)", "neutro"
    if (ver.get("por_cambio") or {}).get(str(c["n"]), {}).get("aplica"):
        return "Se aplica limpio en la copia", "ok"
    return "No se pudo preparar en la copia", "mal"


_FORM_POST = re.compile(r'(<form\b[^>]*\bmethod=["\']?post["\']?[^>]*>)', re.I)


def con_csrf(html: str, csrf: str) -> str:
    """Añade el token CSRF de la sesión a todos los formularios POST de la página."""
    if not csrf:
        return html
    campo = f'<input type="hidden" name="csrf" value="{E(csrf, quote=True)}">'
    return _FORM_POST.sub(lambda m: m.group(1) + campo, html)


def volver_seguro(ruta: str) -> str:
    """Solo rutas internas (evita redirecciones abiertas tras el login)."""
    return ruta if ruta.startswith("/") and not ruta.startswith(("//", "/\\")) else "/"


class LimiteIntentos:
    """Bloquea una IP unos minutos tras varios intentos de contraseña fallidos (el panel puede ser público)."""

    def __init__(self, maximo=10, bloqueo_s=300):
        self.maximo, self.bloqueo_s = maximo, bloqueo_s
        self._f: dict[str, tuple[int, float]] = {}
        self._l = threading.Lock()

    def restante(self, ip: str, ahora: float | None = None) -> int:
        """Segundos de bloqueo que le quedan a esa IP (0 si puede intentarlo)."""
        ahora = time.time() if ahora is None else ahora
        with self._l:
            return max(0, int(self._f.get(ip, (0, 0))[1] - ahora))

    def fallo(self, ip: str, ahora: float | None = None):
        ahora = time.time() if ahora is None else ahora
        with self._l:
            n, hasta = self._f.get(ip, (0, 0.0))
            n = n + 1 if hasta <= ahora else n
            self._f[ip] = (0, ahora + self.bloqueo_s) if n >= self.maximo else (n, 0.0)

    def acierto(self, ip: str):
        with self._l:
            self._f.pop(ip, None)


class Panel:
    def __init__(self, vigilante):
        self.v = vigilante
        self.cfg = vigilante.cfg["panel"]
        self.cuenta = Cuenta(vigilante.datos)
        self.ajustes = Ajustes(vigilante.cfg, vigilante.datos)
        if not self.cuenta.existe():
            if self.cfg.get("usuario") and self.cfg.get("clave"):
                # migración desde la contraseña HTTP Basic: la cuenta se crea con esas credenciales
                self.cuenta.crear(self.cfg["usuario"], self.cfg["clave"], validar=False)
            else:
                log.warning("Panel sin cuenta: abre /configuracion-inicial y usa este código para crearla: %s",
                            self.cuenta.codigo_inicial())

    def token_ok(self, token):
        esperado = self.cfg.get("token") or ""
        return bool(esperado) and hmac.compare_digest(esperado, token or "")

    # ------------------------------------------------------------------ utilidades comunes
    def _planes(self):
        return self.v.gestor.planes.todos()

    def _resumen_apps(self) -> dict:
        """{app: {vulns, crit, comps, pend, contenedores}} de todo lo detectado."""
        est = self.v.estado
        apps: dict[str, dict] = {}
        nuevo = lambda: {"vulns": 0, "crit": 0, "comps": 0, "pend": 0, "contenedores": set()}  # noqa: E731
        for c in est.get("componentes", []):
            if c.get("app"):
                d = apps.setdefault(c["app"], nuevo())
                d["comps"] += 1
                d["contenedores"].update(x.strip() for x in (c.get("contenedor") or "").split(",") if x.strip())
        for h in est.get("hallazgos", {}).values():
            if h.get("app"):
                d = apps.setdefault(h["app"], nuevo())
                d["vulns"] += 1
                d["crit"] += 1 if h["critico"] else 0
        for p in self._planes():
            a = p["componente"].get("app")
            if a in apps and p["estado"] == "pendiente_aprobacion":
                apps[a]["pend"] += 1
        return dict(sorted(apps.items(), key=lambda kv: (-kv[1]["crit"], kv[0])))

    def _datos(self, ctx):
        """(hallazgos, componentes, planes) de la app elegida en el desplegable (o de todas)."""
        est, app = self.v.estado, ctx.get("app", "")
        hs = list(est.get("hallazgos", {}).values())
        comps = list(est.get("componentes", []))
        planes = self._planes()
        if app:
            hs = [h for h in hs if h.get("app") == app]
            comps = [c for c in comps if c.get("app") == app]
            planes = [p for p in planes if p["componente"].get("app") == app]
        return hs, comps, planes

    def envolver(self, titulo, cuerpo, activo="/", ctx=None, **kw):
        ctx = ctx or {}
        hs_f, _, planes = self._datos(ctx)
        pendientes_n = sum(1 for p in planes if p["estado"] == "pendiente_aprobacion")
        criticas = sum(1 for h in hs_f if h["critico"])
        apps, selector = self._resumen_apps(), ""
        if len(apps) > 1 and not activo.startswith("/ajustes"):
            sel = ctx.get("app", "")
            ops = f'<option value="">Todas las apps ({len(apps)})</option>' + "".join(
                f'<option value="{E(a, quote=True)}"{" selected" if a == sel else ""}>{E(a)}: {d["vulns"]} vuln.'
                f'{(", " + str(d["crit"]) + " críticas") if d["crit"] else ""}</option>' for a, d in apps.items())
            selector = f'<label class="sel"><span>App</span><select id="sel-app" aria-label="App">{ops}</select></label>'
        aviso = self.cfg.get("banner") or ""
        if aviso:
            aviso = f'<div class="aviso-demo">{aviso}</div>'
        extra_nav = self.cfg.get("nav_extra") or []
        html = V.pagina(titulo, cuerpo, activo=activo, web=self.v.cfg["general"]["nombre_web"], aviso=aviso,
                        toast=ctx.get("msg", ""), badges={"/correcciones": pendientes_n,
                                                          "/vulnerabilidades": criticas},
                        extra_nav=extra_nav, dialogo_token=False, selector=selector,
                        usuario=ctx.get("usuario", ""),
                        ocupado="Análisis en marcha" if self.v.en_curso else "", **kw)
        return con_csrf(html, ctx.get("csrf", ""))

    def _form_resolver(self, campos: str, texto: str, etiqueta: str, consulta: dict, tipo: str = "fila",
                       resumen: list | None = None) -> str:
        """Formulario con ventana de confirmación: el usuario inicia EXPLÍCITAMENTE la resolución con Claude."""
        aviso = (" Se enviarán a Anthropic, a través de Claude Code, las vulnerabilidades y los ficheros de despliegue del "
                 "proyecto (nunca los .env ni los datos de la app), y consume uso de tu plan de Claude. Claude solo "
                 "propone: no se modificará nada hasta que apruebes cada cambio.")
        # data-claude: el diálogo muestra la elección de modelo/razonamiento y pide la estimación al abrirse
        return (f'<form method="post" action="/api/claude/resolver" data-confirmar="{E(texto + aviso, quote=True)}" '
                f'data-titulo="Corregir con Claude" data-boton="Sí, corregir con Claude" '
                f'data-claude="{E(urllib.parse.urlencode(consulta), quote=True)}"{V.resumen_dialogo(resumen or [])}>{campos}'
                f'{V.boton(etiqueta, tipo, "robot")}</form>')

    def estimacion(self, q: dict) -> dict:
        """Para el diálogo de «Corregir con Claude»: estimaciones por modelo y razonamiento + estado del plan."""
        g = self.v.gestor
        if q.get("app"):
            comps = g.candidatos_app(q["app"])
        else:
            comps = [c for c in self.v.estado.get("componentes", []) if c["clave"] == q.get("clave")]
        m, e = g.eleccion()
        lim = g.consumo.limites()
        return {"defecto": f"{m}|{e}", "n": len(comps), "estimaciones": g.estimaciones(comps),
                "limites": {k: {"uso": w["uso"], "reinicio": consumo.hora_reinicio(w.get("reinicio")),
                                "reiniciada": bool(w.get("reiniciada"))}
                            for k, w in lim["ventanas"].items() if w},
                "medido": _hora(dt.datetime.fromtimestamp(lim["fecha"]).isoformat(timespec="seconds"))
                if lim.get("fecha") else ""}

    def _celda_resolver(self, c: dict, tipo: str = "fila") -> str:
        """Lo que se puede hacer con un componente: pedir la corrección, ver su plan o por qué no se puede."""
        estado, dato = self.v.gestor.estado_resolver(c)
        if estado == "plan":
            if tipo == "fila":
                return f'<a href="/plan/{E(dato)}">Ver el plan</a>'
            plan = self.v.gestor.planes.obtener(dato) or {}
            if plan.get("estado") in TRANSITORIOS:
                return V.boton("Claude está en ello", "secundario", "reloj", href=f"/plan/{dato}")
            return V.boton("Revisar el plan", tipo, "llave", href=f"/plan/{dato}")
        if estado == "disponible":
            return self._form_resolver(f'<input type="hidden" name="clave" value="{E(c["clave"], quote=True)}">',
                                       f"Claude preparará una corrección para {c['nombre']} {c['version']}.",
                                       "Corregir con Claude", {"clave": c["clave"]}, tipo, self._resumen_cambio(c))
        return f'<span class="muted peq">{E(dato) if estado != "sin_vulns" else "—"}</span>'

    def _resumen_cambio(self, c: dict) -> list:
        """Resumen del diálogo de confirmación: componente, vulnerabilidades por gravedad y versión con fix."""
        hs = [h for h in self.v.estado.get("hallazgos", {}).values() if h["componente"] == c["clave"]]
        destino, corrige = self._mejor_version(hs)
        return [("App", c.get("app") or ""), ("Componente", f"{c['nombre']} {c['version']}", "mono"),
                ("Vulnerabilidades", self._por_gravedad(hs)), ("Sugerida", destino or "", "mono"),
                ("Corregiría", f"{corrige} de {len(hs)}. Claude puede elegir otra versión" if destino else "")]

    # ------------------------------------------------------------------ qué arregla cada actualización
    @staticmethod
    def _corrige(hs: list, version: str) -> int:
        """Cuántas de esas vulnerabilidades corrige subir a esa versión (mismo criterio que los planes)."""
        con_fix = [h for h in hs if any(f[:1].isdigit() for f in h.get("corregido_en") or [])]
        return len(con_fix) - len(compatibilidad.no_cubiertos(con_fix, version))

    def _mejor_version(self, hs: list) -> tuple[str | None, int]:
        """(versión, cuántas corrige): la más baja de las que más vulnerabilidades corrigen."""
        versiones = sorted({f for h in hs for f in h.get("corregido_en") or [] if f[:1].isdigit()},
                           key=functools.cmp_to_key(comparar))
        mejor, n = None, 0
        for v in versiones:
            k = self._corrige(hs, v)
            if k > n:
                mejor, n = v, k
        return mejor, n

    def _actualizaciones(self, hs: list, comps: list) -> list[dict]:
        """Una por componente con vulnerabilidades, de más a menos urgente."""
        ramas = self.v.estado.get("info_ramas", {})
        por_clave = {c["clave"]: c for c in comps}
        grupos: dict[str, list] = {}
        for h in hs:
            if h["componente"] in por_clave:
                grupos.setdefault(h["componente"], []).append(h)
        out = []
        for clave, vs in grupos.items():
            cuenta = {s: sum(1 for h in vs if h["severidad"] == s) for s in ORDEN_SEVERIDAD}
            destino, corrige = self._mejor_version(vs)
            abierto = self.v.gestor.planes.abierto_para(clave)
            objetivo = ((abierto or {}).get("analisis") or {}).get("version_objetivo") or ""
            if objetivo[:1].isdigit():          # si ya hay un plan, manda la versión que propone
                destino, corrige = objetivo, self._corrige(vs, objetivo)
            out.append({"c": por_clave[clave], "hs": vs, "n": len(vs), "cuenta": cuenta, "destino": destino, "corrige": corrige,
                        "sin_fix": sum(1 for h in vs if not h.get("corregido_en")), "kev": sum(1 for h in vs if h.get("kev")),
                        "peor": max(vs, key=lambda h: ORDEN_SEVERIDAD[h["severidad"]])["severidad"],
                        "rama": ramas.get(clave) or {}})
        out.sort(key=lambda a: (-ORDEN_SEVERIDAD[a["peor"]], -a["kev"], *(-a["cuenta"][s] for s, _ in V.SEVERIDADES),
                                a["c"]["nombre"], a["c"].get("app") or ""))
        return out

    @staticmethod
    def _por_gravedad(hs: list) -> str:
        """'2 críticas, 5 altas'."""
        cuenta = [(sum(1 for h in hs if h["severidad"] == s), n.lower()) for s, n in V.SEVERIDADES]
        return ", ".join(V.cuantos(n, t) for n, t in cuenta if n)

    def _boton_resolver_app(self, ctx) -> str:
        app = ctx.get("app", "")
        if not app:
            return ""
        candidatos = self.v.gestor.candidatos_app(app)
        n = len(candidatos)
        if not n:
            return ""
        return self._form_resolver(f'<input type="hidden" name="app" value="{E(app, quote=True)}">',
                                   f"Claude preparará una corrección por cada componente de {app} con vulnerabilidades "
                                   f"importantes ({n} en total).", f"Corregir {app} con Claude", {"app": app}, "primario",
                                   [("App", app), ("Componentes", [f"{c['nombre']} {c['version']}" for c in candidatos],
                                                   "mono")])

    def _boton_analizar(self):
        en_curso = self.v.en_curso
        return (f'<form method="post" action="/api/escanear">'
                f'{V.boton("Analizando…" if en_curso else "Analizar ahora", "secundario", "refrescar", attrs="disabled" if en_curso else "")}'
                f'</form>')

    def _analizado(self) -> str:
        ciclo = (self.v.estado.get("ciclos") or [{}])[0]
        estado = V.pill("Web en mantenimiento", "mal") if self.v.mant.activo() else V.pill("Web en línea", "ok")
        return f'{estado}<span class="muted">Analizado el {E(_hora(ciclo.get("fin")))}</span>' if ciclo else estado

    def _aviso_fuentes(self) -> str:
        """Si una fuente falló en el último análisis, un «al día» podría ser falso: se dice arriba del todo."""
        fallos = self.v.estado.get("fallos_fuentes") or []
        if not fallos:
            return ""
        return (f'<div class="banner banner-mal" role="alert">{V.icono("alerta", 20)}<div><b>El último análisis está '
                f'incompleto</b><p>No respondieron: {E("; ".join(fallos))}. Puede haber vulnerabilidades que no salen '
                f'aquí.</p></div>{self._boton_analizar()}</div>')

    # ------------------------------------------------------------------ vista general
    def _titular(self, hs: list, acts: list) -> tuple[str, str]:
        """(titular, frase de apoyo): qué hay que hacer, no solo cuánto hay."""
        incompleto = bool(self.v.estado.get("fallos_fuentes"))
        utiles = [a for a in acts if a["corrige"]]
        corrige, n = sum(a["corrige"] for a in utiles), len(hs)
        if not self.v.estado.get("ciclos") and not hs:
            return "Todavía no hay ningún análisis", "Lanza el primero para ver qué versiones usas y qué hay que actualizar."
        if not hs:
            return (("Sin vulnerabilidades conocidas, pero falta información", "No han respondido todas las fuentes.") if incompleto
                    else ("Todo al día", "No hay vulnerabilidades conocidas en lo que tienes desplegado."))
        total = V.cuantos(n, "vulnerabilidad", "vulnerabilidades")
        if not utiles:
            return f"{total}, ninguna con arreglo publicado", "Valora el modo mantenimiento si alguna te afecta de verdad."
        verbo = "corrige" if len(utiles) == 1 else "corrigen"
        cuales = (f"tus {n} vulnerabilidades" if corrige == n and n > 1 else "tu única vulnerabilidad" if n == 1
                  else f"{corrige} de tus {n} vulnerabilidades")
        urg, crit = sum(1 for a in acts if a["kev"]), sum(1 for a in acts if a["peor"] == "CRITICA")
        if urg:
            apoyo = ("Empieza por la urgente: tiene" if urg == 1 else f"Empieza por las {urg} urgentes: tienen") + " fallos que ya se están explotando."
        elif crit:
            apoyo = f"Ninguna se está explotando ahora. Empieza por {'la crítica' if crit == 1 else f'las {crit} críticas'}."
        else:
            apoyo = "No hay nada crítico ni que se esté explotando."
        return f"{V.cuantos(len(utiles), 'actualización', 'actualizaciones')} {verbo} {cuales}", apoyo

    @staticmethod
    def _corto(nombre: str) -> str:
        return nombre if len(nombre) <= 14 else nombre.rsplit("/", 1)[-1]

    def _mapa(self, comps: list, acts: list) -> str:
        """Un bloque por componente, agrupados por web; el color es el de su peor vulnerabilidad."""
        webs: dict[str, dict] = {}
        for a in acts:
            webs.setdefault(a["c"].get("app") or "", {"acts": [], "bien": []})["acts"].append(a)
        malos = {a["c"]["clave"] for a in acts}
        for c in comps:
            w = webs.setdefault(c.get("app") or "", {"acts": [], "bien": []})
            if c["clave"] not in malos:
                w["bien"].append(c)
        orden = sorted(webs, key=lambda w: (-max((ORDEN_SEVERIDAD[a["peor"]] for a in webs[w]["acts"]), default=0),
                                            -sum(a["n"] for a in webs[w]["acts"]), w))
        plegadas = [w for w in orden if not webs[w]["acts"]] if len(orden) > 10 else []
        out = []
        for w in orden:
            if w in plegadas:
                continue
            nombre = w or self.v.cfg["general"]["nombre_web"]
            d, bl = webs[w], []
            for a in d["acts"][:11]:
                c, tam = a["c"], "bl-g" if a["n"] > 30 else "bl-m" if a["n"] > 12 else ""
                href = "/vulnerabilidades?" + urllib.parse.urlencode({"app": w, "comp": c["clave"]})
                txt = (f'{c["nombre"]} {c["version"]}: {V.cuantos(a["n"], "vulnerabilidad", "vulnerabilidades")}, '
                       f'la peor de gravedad {V.NOMBRE_SEV[a["peor"]].lower()}')
                bl.append(f'<a class="bl bl-{a["peor"]} {tam}" href="{E(href, quote=True)}" title="{E(txt, quote=True)}" '
                          f'aria-label="{E(txt, quote=True)}"><b>{E(self._corto(c["nombre"]))}</b><span>{a["n"]}</span></a>')
            ficha = E("/vulnerabilidades?" + urllib.parse.urlencode({"app": w}), quote=True)
            if len(d["acts"]) > 11:
                resto = d["acts"][11:]
                bl.append(f'<a class="bl bl-{resto[0]["peor"]}" href="{ficha}"><b>{len(resto)} más</b><span>{sum(a["n"] for a in resto)}</span></a>')
            if len(d["bien"]) <= 2:
                bl += [f'<a class="bl bl-ok" href="{ficha}" title="{E(c["nombre"], quote=True)} {E(c["version"], quote=True)}">'
                       f'<b>{E(self._corto(c["nombre"]))}</b><span>Sin fallos</span></a>' for c in d["bien"]]
            else:
                bl.append(f'<a class="bl bl-ok" href="{ficha}"><b>{len(d["bien"])} componentes</b><span>Sin fallos</span></a>')
            n = sum(a["n"] for a in d["acts"])
            out.append(f'<div class="mw {"mw-6" if len(bl) > 5 else "mw-3" if len(bl) > 2 else ""}"><button type="button" class="mw-h" aria-pressed="false" '
                       f'data-web="{E(w, quote=True)}" data-nombre="{E(nombre, quote=True)}" title="Ver solo las actualizaciones de {E(nombre, quote=True)}">'
                       f'<b>{E(nombre)}</b><span>{V.cuantos(n, "fallo") if n else "sin fallos"}</span></button><div class="mw-b">{"".join(bl)}</div></div>')
        pleg = ""
        if plegadas:
            enlaces = ", ".join(f'<a href="{E("/vulnerabilidades?" + urllib.parse.urlencode({"app": w}), quote=True)}">'
                                f'{E(w or self.v.cfg["general"]["nombre_web"])}</a>' for w in plegadas)
            pleg = f'<details><summary>{V.cuantos(len(plegadas), "web")} sin fallos</summary><div>{enlaces}</div></details>'
        return f'<div class="mapa">{"".join(out)}</div>{pleg}'

    def _leyenda(self, hs: list, ctx) -> str:
        cuenta = {s: sum(1 for h in hs if h["severidad"] == s) for s in ORDEN_SEVERIDAD}
        li = "".join(f'<a class="sev sev-{s}" href="{E(self._url_filtro(s, ctx), quote=True)}"><i aria-hidden="true"></i><span><b>{cuenta[s]}</b> '
                     f'{n.lower() if cuenta[s] == 1 else n.lower() + "s"}</span></a>' for s, n in V.SEVERIDADES)
        if cuenta["DESCONOCIDA"]:
            li += f'<span class="sev"><i aria-hidden="true"></i><span><b>{cuenta["DESCONOCIDA"]}</b> sin puntuar</span></span>'
        kev = sum(1 for h in hs if h.get("kev"))
        if kev:
            q = urllib.parse.urlencode({"kev": 1} | ({"app": ctx["app"]} if ctx.get("app") else {}))
            li += f'<a class="sev" href="/vulnerabilidades?{q}">{V.icono("alerta", 14)}<span><b>{kev}</b> {"explotada" if kev == 1 else "explotadas"}</span></a>'
        return (f'<div class="mapa-l"><span class="kpi" data-k="vulns"><b class="kpi-v">{len(hs)}</b> '
                f'{"vulnerabilidad" if len(hs) == 1 else "vulnerabilidades"}:</span>{li}'
                f'<span class="sev sev-ok"><i aria-hidden="true"></i>Sin fallos</span></div>')

    def _salto(self, a: dict) -> str:
        if a["destino"]:
            return V.version_salto(a["c"]["version"], a["destino"])
        return f'<span class="mono">{E(a["c"]["version"])}</span> <span class="muted peq">sin arreglo publicado</span>'

    def _tarjeta_urgente(self, a: dict, varias: bool) -> str:
        c = a["c"]
        arregla = (f'La actualización corrige {a["corrige"]} de {V.cuantos(a["n"], "fallo")}.' if a["destino"]
                   else "Todavía no hay ninguna versión que lo corrija.")
        rama = f' La rama {E(str(a["rama"]["rama"]))} ya no recibe parches.' if a["rama"].get("sin_soporte") else ""
        web = f'<span class="muted">{E(c.get("app") or "")}</span>' if varias else ""
        return (f'<article class="urg" data-app="{E(c.get("app") or "", quote=True)}"><div class="urg-h"><h3>{E(c["nombre"])} {self._salto(a)}</h3>'
                f'{web}</div>'
                f'<p><b>{V.cuantos(a["kev"], "explotado", "explotados")} ahora mismo.</b> {arregla}{rama}</p>'
                f'<div class="urg-f">{V.cuentas_sev(a["cuenta"])}{self._celda_resolver(c, "primario")}</div></article>')

    def _tabla_cola(self, titulo: str, acts: list, id_: str, varias: bool) -> str:
        filas = []
        for i, a in enumerate(acts):
            c = a["c"]
            app = c.get("app") or ""
            href = "/vulnerabilidades?" + urllib.parse.urlencode({"app": app, "comp": c["clave"]})
            peso = sum(a["cuenta"][s] * 1000 ** (3 - k) for k, (s, _) in enumerate(V.SEVERIDADES))
            filas.append(
                f'<tr data-app="{E(app, quote=True)}"{" data-extra" if i >= 8 and len(acts) > 10 else ""}><td class="td-n" data-v="{E(c["nombre"], quote=True)}">'
                f'<b><a href="{E(href, quote=True)}">{E(c["nombre"])}</a></b></td>'
                f'<td data-l="Actualización">{self._salto(a)}</td>'
                + (f'<td data-l="Web">{E(app) or "—"}</td>' if varias else "")
                + f'<td data-l="Fallos" data-v="{peso}">{V.cuentas_sev(a["cuenta"])}</td>'
                f'<td class="col-corr" data-l="Corrige" data-v="{a["corrige"]}">{a["corrige"]} de {a["n"]}</td>'
                f'<td class="accion">{self._celda_resolver(c, "secundario btn-sm")}</td></tr>')
        cab = (V.th("Componente") + V.th("Actualización") + (V.th("Web") if varias else "") + V.th("Fallos", "num", desc=True)
               + V.th("Corrige", "num", desc=True) + "<th><span class='sr'>Acción</span></th>")
        corta = len(acts) > 10
        mas = ('<div class="mas">' + V.boton(f"Ver las {len(acts)}", "secundario", attrs='data-mas type="button"') + "</div>") if corta else ""
        return V.tarjeta(f'<div class="tabla"><table id="{id_}" class="apila t-cola{" corta" if corta else ""}" data-corta><thead><tr>{cab}</tr></thead>'
                         f'<tbody>{"".join(filas)}</tbody></table></div>{mas}', titulo)

    def _cola(self, acts: list, varias: bool) -> str:
        urg = [a for a in acts if a["kev"]]
        grupos = [("Crítico", [a for a in acts if not a["kev"] and a["peor"] == "CRITICA"]),
                  ("Importante", [a for a in acts if not a["kev"] and a["peor"] == "ALTA"]),
                  ("Puede esperar", [a for a in acts if not a["kev"] and a["peor"] not in ("CRITICA", "ALTA")])]
        out = ""
        if urg:
            out += V.tarjeta(f'<div class="urgentes">{"".join(self._tarjeta_urgente(a, varias) for a in urg)}</div>',
                             "Urgente, se están explotando")
        out += "".join(self._tabla_cola(t, g, f"t-cola-{i}", varias) for i, (t, g) in enumerate(grupos) if g)
        ver_todas = V.boton("Ver todas las webs", "secundario btn-sm", attrs='id="solo-x" type="button"')
        solo = (f'<div class="solo" id="solo" hidden><span>Solo <b id="solo-n"></b></span>'
                f'{ver_todas}<a id="solo-f" href="/">Abrir la ficha de la web</a></div>'
                f'<div id="solo-nada" hidden>{V.vacio("Esta web no tiene nada pendiente de actualizar.")}</div>')
        return f'<div class="cola" id="cola">{solo}{out}</div>'

    def inicio(self, ctx):
        """Vista general: qué actualizar primero. Con una app elegida, lo mismo pero solo de ella."""
        est, app = self.v.estado, ctx.get("app", "")
        hs, comps, _ = self._datos(ctx)
        apps = self._resumen_apps()
        acts = self._actualizaciones(hs, comps)
        varias = not app and len(apps) > 1
        h1, apoyo = self._titular(hs, acts)
        partes = [self._aviso_fuentes()]
        if self.v.mant.activo():
            partes.append(f'''<div class="banner banner-mal">{V.icono("power", 20)}<div><b>La web está en modo mantenimiento</b>
<p>{E(self.v.mant.info().get("motivo", ""))}</p></div>{V.boton("Gestionar", "secundario", href="/mantenimiento")}</div>''')
        if not comps:
            partes.append(self._tabla_webs(apps))
        elif app:
            ficha = "/vulnerabilidades?" + urllib.parse.urlencode({"app": app})
            partes.append(V.tarjeta(self._mapa(comps, acts) + self._leyenda(hs, ctx), "Mapa de componentes",
                                    V.boton("Abrir la ficha de la web", "secundario btn-sm", href=ficha)))
        else:
            conmuta = ('<div class="conmuta" role="group" aria-label="Cómo ver las webs">'
                       '<button type="button" data-vista="mapa" aria-pressed="true">Mapa</button>'
                       '<button type="button" data-vista="tabla" aria-pressed="false">Tabla</button></div>') if apps else ""
            tabla = f'<div id="vista-tabla" hidden>{self._tabla_webs(apps)}</div>' if apps else ""
            partes.append(V.tarjeta(f'<div id="vista-mapa">{self._mapa(comps, acts)}</div>{tabla}{self._leyenda(hs, ctx)}',
                                    f"Webs vigiladas ({len(apps)})" if apps else "Componentes", conmuta))
        if acts:
            partes.append(self._cola(acts, varias))
        viejas = [c for c in comps if (est.get("info_ramas", {}).get(c["clave"]) or {}).get("sin_soporte")]
        if viejas:
            partes.append(V.tarjeta('<div class="sops">' + "".join(
                f'<div class="callout">{V.icono("alerta", 16)}<div><b>{E(c["nombre"])}</b> <span class="mono">{E(c["version"])}</span>'
                f'{(" en " + E(c["app"])) if varias and c.get("app") else ""}<div class="muted peq">Sin parches desde el '
                f'{E(_dia(est["info_ramas"][c["clave"]].get("fin_soporte")))}</div></div></div>' for c in viejas) + "</div>",
                "Ramas sin soporte"))
        return self.envolver("Vista general", "".join(partes), "/", ctx, h1=h1, subtitulo=f"<span>{E(apoyo)}</span>{self._analizado()}",
                             acciones=self._boton_resolver_app(ctx) + self._boton_analizar(),
                             refrescar=6 if self.v.en_curso else 0)

    # ------------------------------------------------------------------ webs (apps)
    # estado -> (texto, tono, icono)
    ESTADOS_WEB = {"critica": ("Crítica", "mal", "alerta"), "vulnerable": ("Vulnerable", "aviso", "alerta"),
                   "desactualizada": ("Desactualizada", "neutro", "reloj"), "ok": ("Al día", "ok", "check")}

    def _pill_web(self, estado: str) -> str:
        texto, tono, ic = self.ESTADOS_WEB[estado]
        return V.pill(texto, tono, icono_nombre=ic)

    def _url_web(self, app: str) -> str:
        """URL con la que se comprueba la web (por app o la general); solo para mostrarla."""
        apl = self.v.cfg.get("aplicacion", {})
        url = (apl.get("salud") or {}).get(self.v.apps_dirs.get(app, ""), "")
        if not url and len(self._resumen_apps()) <= 1:
            url = self.v.cfg["deteccion"].get("url_web") or apl.get("url_salud") or ""
        return url

    def _datos_web(self, app: str) -> dict:
        """Lo que muestran la tabla de webs y la ficha del detalle para una app."""
        est = self.v.estado
        ramas = est.get("info_ramas", {})
        cuenta = {s: 0 for s, _ in V.SEVERIDADES}
        for h in est.get("hallazgos", {}).values():
            if h.get("app") == app and h["severidad"] in cuenta:
                cuenta[h["severidad"]] += 1
        comps = [c for c in est.get("componentes", []) if c.get("app") == app]
        con_rama = [c for c in comps if ramas.get(c["clave"])]
        desact = [c for c in con_rama
                  if ramas[c["clave"]].get("desactualizada") or ramas[c["clave"]].get("sin_soporte")]
        # versión que se enseña: el runtime principal, preferentemente uno con versión más nueva disponible
        principal = (desact or con_rama or [c for c in comps if c["tipo"] == "runtime"] or [None])[0]
        if cuenta["CRITICA"]:
            estado = "critica"
        elif cuenta["ALTA"]:
            estado = "vulnerable"
        elif desact:
            estado = "desactualizada"
        else:
            estado = "ok"
        ultima = (ramas.get(principal["clave"]) or {}).get("ultima_de_rama") if principal else None
        return {"cuenta": cuenta, "comps": comps, "desact": desact, "principal": principal, "estado": estado,
                "ultima": str(ultima) if ultima else None, "url": self._url_web(app)}

    @staticmethod
    def _celda_version(d: dict) -> str:
        c = d["principal"]
        if not c:
            return '<span class="muted">—</span>'
        extra = (f'<div class="muted peq">{len(d["desact"])} componentes desactualizados</div>'
                 if len(d["desact"]) > 1 else "")
        return f'<div class="web-v"><b>{E(c["nombre"])}</b> {V.version_salto(c["version"], d["ultima"])}{extra}</div>'

    def _tabla_webs(self, apps: dict) -> str:
        ciclo = (self.v.estado.get("ciclos") or [None])[0]
        titulo = f"Webs vigiladas ({len(apps)})"
        if not apps:
            if self.v.en_curso:
                cuerpo = V.cargando("Analizando: las webs aparecerán aquí en cuanto termine.")
            elif not ciclo:
                cuerpo = V.error("Todavía no se ha completado ningún análisis. Pulsa «Analizar ahora» y, si "
                                 "vuelve a fallar, revisa los registros del contenedor.", self._boton_analizar())
            else:
                cuerpo = V.vacio("No se ha detectado ninguna web (proyecto docker compose) en el último análisis.",
                                 "info")
            return V.tarjeta(cuerpo, titulo)
        escaneo = _hora(ciclo.get("fin")) if ciclo else "—"
        varios = len(self.v.equipos) > 1           # con agentes: columna «Equipo» con su estado
        filas = []
        for app, resumen in apps.items():
            d = self._datos_web(app)
            celda_eq = ""
            if varios:
                id_eq = next((c.get("equipo", "") for c in d["comps"]), "")
                eq = self.v.equipo(id_eq)
                nombre_eq = "Este servidor" if not id_eq else (eq.nombre if eq else "(revocado)")
                estado_eq = ("" if not id_eq else V.pill("En línea", "ok") if eq and eq.en_linea()
                             else V.pill("Sin conexión", "mal"))
                celda_eq = (f'<td data-l="Equipo" data-v="{E(nombre_eq)}"><span class="peq">{E(nombre_eq)}</span>'
                            f'{"<div>" + estado_eq + "</div>" if estado_eq else ""}</td>')
            orden_e = list(self.ESTADOS_WEB).index(d["estado"])
            pend = (f'<div>{V.pill(V.cuantos(resumen["pend"], "corrección", "correcciones") + " por aprobar", "info")}</div>'
                    if resumen["pend"] else "")
            url = (f'<span class="url" title="{E(d["url"])}">{E(d["url"])}</span>'
                   if d["url"] else '<span class="url">sin URL configurada</span>')
            href = "/vulnerabilidades?app=" + urllib.parse.quote(app)
            c = d["principal"]
            texto = f'{app} {d["url"]} {" ".join(x["nombre"] for x in d["comps"])}'.lower()
            celdas_sev = "".join(f'<td class="num sevc" data-l="{E(n)}s" data-v="{d["cuenta"][s]}">'
                                 f'{V.contador_sev(d["cuenta"][s], s)}</td>' for s, n in V.SEVERIDADES)
            filas.append(
                f'<tr data-href="{E(href)}" data-estado="{d["estado"]}" data-texto="{E(texto)}">'
                f'<td class="td-n" data-v="{E(app)}"><div class="web-n"><b><a href="{E(href)}">{E(app)}</a></b>{url}</div></td>'
                f'{celda_eq}<td data-l="Versión" data-v="{E(c["nombre"] if c else "")}">{self._celda_version(d)}</td>'
                f'<td data-l="Estado" data-v="{orden_e}"><div>{self._pill_web(d["estado"])}{pend}</div></td>{celdas_sev}'
                f'<td data-l="Último escaneo" data-v="{E((ciclo or {}).get("fin", ""))}"><span>{E(escaneo)}</span></td></tr>')
        filtros = V.filtros("#t-webs", "Buscar web, URL o componente", "webs",
                            [("estado", k, ic, n) for k, (n, _, ic) in self.ESTADOS_WEB.items()], abajo=True)
        cabecera = (V.th("Web") + (V.th("Equipo") if varios else "") + V.th("Versión actual → última") + V.th("Estado", "num")
                    + "".join(V.th(n + "s", "num", "num sevc", desc=True) for _, n in V.SEVERIDADES) + V.th("Último escaneo"))
        tabla = (f'{filtros}<div class="tabla tabla-fija"><table id="t-webs" class="apila"><thead><tr>{cabecera}'
                 f'</tr></thead><tbody>{"".join(filas)}</tbody></table></div>'
                 + V.sin_coincidencias("#t-webs", "Ninguna web coincide con estos filtros."))
        return tabla

    def _detalle_web(self, comps: list, acts: list, tabla: str) -> str:
        """Dos paneles: los componentes de la web y, al lado, la ficha del elegido con sus vulnerabilidades."""
        malos = {a["c"]["clave"] for a in acts}
        bien = [c for c in comps if c["clave"] not in malos]
        total = sum(a["n"] for a in acts)
        items = [f'<button type="button" class="co" data-sel-comp="" aria-pressed="true"><span></span><b>Todos los fallos</b><span>{total}</span></button>']
        fichas = []
        planes = {p["componente"]["clave"]: p for p in reversed(self._planes())}
        for a in acts:
            c = a["c"]
            clave = E(c["clave"], quote=True)
            peor = (V.cuantos(a["cuenta"][a["peor"]], V.NOMBRE_SEV[a["peor"]].lower()) if a["peor"] in V.NOMBRE_SEV and a["peor"] != "DESCONOCIDA"
                    else "sin puntuar")
            items.append(f'<button type="button" class="co" data-sel-comp="{clave}" aria-pressed="false"><span class="sev sev-{a["peor"]}">'
                         f'<i aria-hidden="true"></i></span><span><b>{E(c["nombre"])}</b><small>{peor}</small></span><span>{a["n"]}</span></button>')
            quedan = a["n"] - a["corrige"]
            notas = []
            if a["sin_fix"]:
                notas.append(f'{a["sin_fix"]} sin arreglo publicado')
            if a["destino"] and quedan > a["sin_fix"]:
                notas.append(f'{quedan - a["sin_fix"]} se {"corrige" if quedan - a["sin_fix"] == 1 else "corrigen"} en otra versión')
            texto = f'Actualizar corrige {a["corrige"]} de {V.cuantos(a["n"], "fallo")}' if a["destino"] else V.cuantos(a["n"], "fallo")
            rama = (f'<div class="callout">{V.icono("alerta", 16)}<div>La rama {E(str(a["rama"]["rama"]))} no recibe parches de seguridad desde el '
                    f'{E(_dia(a["rama"].get("fin_soporte")))}.</div></div>') if a["rama"].get("sin_soporte") else ""
            ult, pl = "", planes.get(c["clave"])
            if pl and self.v.gestor.estado_resolver(c)[0] != "plan":
                estado_pl = V.ESTADOS_PLAN.get(pl["estado"], (pl["estado"],))[0].lower()
                ult = f'<a class="peq" href="/plan/{E(pl["id"])}">Último plan: {E(estado_pl)}</a>'
            version = f'<div class="fc-v">{E(c["version"])}</div>'
            fichas.append(
                f'<section class="fc" data-ficha-comp="{clave}" hidden><div class="fc-h"><div><h2>{E(c["nombre"])}</h2>'
                f'{V.version_salto(c["version"], a["destino"]) if a["destino"] else version}</div>'
                f'<div class="fc-x">{self._celda_resolver(c, "primario")}{ult}</div></div>'
                f'<div><div class="fc-t"><b>{texto}</b><span class="muted">{", ".join(notas) or "No queda ninguno"}</span></div>'
                f'{V.barra_sev(a["cuenta"])}</div>{rama}</section>')
        if bien:
            lis = "".join(f'<li><span>{E(c["nombre"])}</span><span class="mono muted">{E(c["version"])}</span></li>' for c in bien)
            items.append(f'<details{"" if acts else " open"}><summary>{V.cuantos(len(bien), "componente")} sin fallos</summary><div><ul>{lis}</ul></div></details>')
        cab = f'{V.cuantos(len(comps), "componente")}, {V.cuantos(total, "fallo")}'
        return (f'<div class="dos"><div class="lc"><h2>{cab}</h2>{"".join(items if acts else items[1:])}</div>'
                f'<div id="ficha">{"".join(fichas)}{tabla}</div></div>')

    @staticmethod
    def _enlace_web(url: str) -> str:
        if url.startswith(("http://", "https://")):
            return f'<a href="{E(url)}" target="_blank" rel="noopener">{E(url)} {V.icono("externo", 14)}</a>'
        return E(url) if url else "Sin URL configurada"

    @staticmethod
    def _url_filtro(sev: str, ctx) -> str:
        q = {"sev": sev} | ({"app": ctx["app"]} if ctx.get("app") else {})
        return "/vulnerabilidades?" + urllib.parse.urlencode(q)

    def _app_txt(self, x, ctx) -> str:
        """Nombre de la app bajo el componente, solo cuando se están viendo varias a la vez."""
        if ctx.get("app") or not x.get("app") or len(self._resumen_apps()) < 2:
            return ""
        return f'<div class="muted peq">{E(x["app"])}</div>'

    @staticmethod
    def _enlace_cve(h):
        url = (h.get("referencias") or [None])[0]
        if h["id"].startswith("CVE-"):
            url = f"https://nvd.nist.gov/vuln/detail/{h['id']}"
        return f'<a href="{E(url)}" target="_blank" rel="noopener">{E(h["id"])}</a>' if url else E(h["id"])

    @staticmethod
    def _tags(h):
        t = '<span class="tag tag-kev" title="En el catálogo CISA de vulnerabilidades explotadas">Explotada</span>' \
            if h.get("kev") else ""
        return t

    # ------------------------------------------------------------------ vulnerabilidades
    def vulnerabilidades(self, ctx):
        """Detalle de vulnerabilidades: de una web (si hay app elegida) o de todas."""
        hs = sorted(self._datos(ctx)[0],
                    key=lambda h: (not h["critico"], not h.get("kev"), -ORDEN_SEVERIDAD[h["severidad"]],
                                   -(h.get("cvss") or 0)))
        planes = {p["componente"]["clave"]: p for p in reversed(self._planes())}
        app = ctx.get("app", "")
        comps = {c["clave"]: c for c in self.v.estado.get("componentes", [])}
        celdas_accion: dict[str, str] = {}      # una vez por componente: estado_resolver no es gratis

        def accion(h):
            clave = h["componente"]
            if clave not in celdas_accion:
                c = comps.get(clave)
                celda = self._celda_resolver(c) if c else '<span class="muted">—</span>'
                pl = planes.get(clave)
                if pl and not (c and self.v.gestor.estado_resolver(c)[0] == "plan"):
                    estado_pl = V.ESTADOS_PLAN.get(pl["estado"], (pl["estado"],))[0]
                    celda += f'<div class="peq"><a href="/plan/{pl["id"]}">Último plan: {E(estado_pl.lower())}</a></div>'
                celdas_accion[clave] = celda
            return celdas_accion[clave]

        filas = []
        for i, h in enumerate(hs):
            epss = h.get("epss")
            epss_html = (f'<div class="meter"><b>{epss:.0%}</b><span><i style="width:{max(epss * 100, 3):.0f}%"></i>'
                         f'</span></div>') if epss is not None else '<span class="muted">—</span>'
            fix = h.get("corregido_en") or []
            fix_html = ("<div>" + "".join(f'<div class="mono fix">{E(x)}</div>' for x in fix) + "</div>" if fix
                        else '<span class="muted">Sin fix</span>')
            texto = f"{h['id']} {h['nombre']} {h['version']} {h.get('app', '')} {h['resumen']}".lower()
            filas.append(
                f'<tr data-comp="{E(h["componente"], quote=True)}" data-sev="{h["severidad"]}" data-kev="{1 if h.get("kev") else 0}" data-texto="{E(texto)}">'
                f'<td data-l="Gravedad" data-v="{ORDEN_SEVERIDAD[h["severidad"]]}">{V.sev(h["severidad"])}</td>'
                f'<td class="td-cve" data-v="{E(h["id"])}"><span class="mono">{self._enlace_cve(h)}</span>{self._tags(h)}'
                f'<span class="orig muted peq">{E(h["fuente"])}{", " + E(_dia(h["publicado"])) if h.get("publicado") else ""}</span>'
                f'<div class="clamp muted peq" title="{E(h["resumen"])}">{E(h["resumen"])}</div></td>'
                f'<td class="col-comp" data-l="Componente" data-v="{E(h["nombre"])}"><b>{E(h["nombre"])}</b>{self._app_txt(h, ctx)}'
                + (f'<div class="mono muted">{E(h["version"])}</div></td>' if app else
                   f'</td><td class="mitad" data-l="Versión afectada" data-v="{E(h["version"])}"><span class="mono">{E(h["version"])}</span></td>') +
                f'<td class="mitad" data-l="Versión con fix" data-v="{E(fix[0] if fix else "")}">{fix_html}</td>'
                f'<td class="num mitad" data-l="CVSS" data-v="{h.get("cvss") or 0}">{h.get("cvss") or "—"}</td>'
                f'<td class="num mitad" data-l="EPSS" data-v="{epss or 0}">{epss_html}</td>'
                + ("" if app else f'<td class="accion">{accion(h)}</td>') + "</tr>")
        chips = "".join(f'<button class="chip" data-sev="{s}" type="button" aria-pressed="false">{V.sev(s)}</button>' for s, _ in V.SEVERIDADES)
        filtros = f'''<div class="filtros"><label class="buscar">{V.icono("buscar", 16)}<input id="f-q" type="search"
placeholder="Buscar CVE, componente o texto" aria-label="Buscar vulnerabilidades"></label><div class="chips-f">{chips}
<button class="chip" id="f-kev" type="button" aria-pressed="false">{V.icono("alerta", 14)}Solo explotadas</button></div>
<span class="contador" id="f-n" aria-live="polite"></span></div>'''
        boton_mas = V.boton("Mostrar más", "secundario", attrs='id="f-mas" type="button" hidden')
        cabecera = (V.th("Gravedad", "num", desc=True) + V.th("CVE y descripción") + V.th("Componente", clase="col-comp") + ("" if app else V.th("Versión afectada"))
                    + V.th("Versión con fix") + V.th("CVSS", "num", "num", True) + V.th("EPSS", "num", "num", True)
                    + ("" if app else "<th>Corrección</th>"))
        if filas:
            tabla = (f'{filtros}<div class="tabla tabla-fija"><table id="t-vulns" class="apila"><thead><tr>{cabecera}</tr></thead>'
                     f'<tbody>{"".join(filas)}</tbody></table></div><div class="mas">{boton_mas}</div>'
                     + V.sin_coincidencias("#t-vulns", "Ninguna vulnerabilidad coincide con estos filtros."))
        elif self.v.en_curso:
            tabla = V.cargando("Analizando: las vulnerabilidades aparecerán aquí en cuanto termine.")
        elif not self.v.estado.get("ciclos"):
            tabla = V.error("Todavía no se ha completado ningún análisis.", self._boton_analizar())
        else:
            tabla = V.vacio("Sin vulnerabilidades activas")
        cuerpo = self._aviso_fuentes()
        if app:
            mios = [c for c in comps.values() if c.get("app") == app]
            cuerpo += self._detalle_web(mios, self._actualizaciones(hs, mios), tabla)
            sub = f'{self._analizado()}<span>{self._enlace_web(self._url_web(app))}</span>'
        else:
            cuerpo += V.tarjeta(tabla)
            sub = f"{len(hs)} activas. Primero las explotadas y las críticas."
        titulo = app or "Vulnerabilidades"
        return self.envolver(titulo, cuerpo, "/vulnerabilidades", ctx,
                             subtitulo=sub, migas=[("Vista general", "/?app=")] if app else None,
                             acciones=self._boton_resolver_app(ctx) + self._boton_analizar(),
                             refrescar=6 if self.v.en_curso and not filas else 0)

    # ------------------------------------------------------------------ componentes
    def componentes(self, ctx):
        est = self.v.estado
        hs, comps, _ = self._datos(ctx)
        ramas = est.get("info_ramas", {})
        origenes = {"exec": "Comando en el contenedor", "env": "Variables de la imagen", "imagen": "Etiqueta de imagen",
                    "fichero": "Fichero del proyecto", "http": "Cabeceras HTTP", "manual": "Configuración"}
        filas = []
        for c in comps:
            cuenta = {s: 0 for s, _ in V.SEVERIDADES}
            for h in hs:
                if h["componente"] == c["clave"] and h["severidad"] in cuenta:
                    cuenta[h["severidad"]] += 1
            total = sum(cuenta.values())
            peso = sum(n * 100 ** (3 - i) for i, (s, _) in enumerate(V.SEVERIDADES) for n in [cuenta[s]])
            vul = (f'<div class="cnts">{"".join(V.contador_sev(cuenta[s], s) for s, _ in V.SEVERIDADES if cuenta[s])}</div>'
                   if total else V.pill("Sin vulnerabilidades", "ok"))
            r = ramas.get(c["clave"]) or {}
            if r.get("sin_soporte"):
                soporte, k_sop = V.pill(f"Sin soporte ({r['rama']})", "mal"), "sin"
            elif r:
                soporte, k_sop = V.pill(f"Hasta {_dia(r.get('fin_soporte'))}", "ok"), "ok"
            else:
                soporte, k_sop = '<span class="muted">—</span>', "na"
            desact = bool(r.get("desactualizada"))
            ultima = str(r["ultima_de_rama"]) if desact and r.get("ultima_de_rama") else None
            detalle = c["detalle"]
            for raiz in self.v.cfg["deteccion"].get("rutas_proyecto") or []:
                detalle = detalle.replace(raiz.rstrip("/") + "/", "")
            tipo = c["ecosistema"] or ("Runtime" if c["tipo"] == "runtime" else c["tipo"])
            texto = f'{c["nombre"]} {c["version"]} {tipo} {c.get("app", "")} {c.get("contenedor", "")}'.lower()
            filas.append(
                f'<tr data-texto="{E(texto)}" data-vul="{"si" if total else "no"}" data-soporte="{k_sop}" '
                f'data-desact="{"si" if desact else "no"}">'
                f'<td class="td-n" data-v="{E(c["nombre"])}"><b>{E(c["nombre"])}</b><div class="muted peq">{E(tipo)}'
                f'{(", " + E(c["app"])) if c.get("app") and not ctx.get("app") else ""}</div></td>'
                f'<td data-l="Versión" data-v="{1 if ultima else 0}">{V.version_salto(c["version"], ultima or (c["version"] if r else None))}</td>'
                f'<td data-l="Vulnerabilidades" data-v="{peso}">{vul}</td><td data-l="Soporte" data-v="{ {"sin": 0, "ok": 1, "na": 2}[k_sop]}">{soporte}</td>'
                f'<td data-l="Detectado por">{E(origenes.get(c["origen"], c["origen"]))}<div class="muted peq ruta" title="{E(c["detalle"])}">'
                f'{E(detalle[-70:])}{(", " + E(c["contenedor"])) if c["contenedor"] else ""}</div></td>'
                f'<td class="accion">{self._celda_resolver(c)}</td></tr>')
        if filas:
            filtros = V.filtros("#t-comps", "Buscar componente o contenedor", "componentes", [
                ("vul", "si", "alerta", "Con vulnerabilidades"), ("desact", "si", "reloj", "Desactualizados"),
                ("soporte", "sin", "x", "Sin soporte")])
            cabecera = (V.th("Componente y tipo") + V.th("Versión actual → última", "num")
                        + V.th("Vulnerabilidades", "num", desc=True) + V.th("Soporte", "num") + V.th("Detectado por")
                        + "<th>Corrección</th>")
            cuerpo = (V.tarjeta(f'{filtros}<div class="tabla tabla-fija"><table id="t-comps" class="apila"><thead><tr>{cabecera}</tr></thead>'
                                  f'<tbody>{"".join(filas)}</tbody></table></div>'
                                  + V.sin_coincidencias("#t-comps", "Ningún componente coincide con estos filtros.")))
        elif self.v.en_curso:
            cuerpo = V.tarjeta(V.cargando("Analizando: los componentes aparecerán aquí en cuanto termine."))
        elif not est.get("ciclos"):
            cuerpo = V.tarjeta(V.error("Todavía no se ha completado ningún análisis. Pulsa «Analizar ahora» y, si "
                                       "vuelve a fallar, revisa los registros del contenedor.", self._boton_analizar()))
        else:
            cuerpo = V.tarjeta(V.vacio("No se ha detectado ningún componente. Revisa [deteccion] en la configuración.",
                                       "info"))
        return self.envolver("Componentes", self._aviso_fuentes() + cuerpo, "/componentes", ctx,
                             subtitulo=f"{V.cuantos(len(comps), 'componente detectado', 'componentes detectados')}. Claude solo trabaja cuando pulsas «Corregir con Claude».",
                             acciones=self._boton_resolver_app(ctx) + self._boton_analizar(),
                             refrescar=6 if self.v.en_curso and not filas else 0)

    # ------------------------------------------------------------------ correcciones
    GRUPO_PLAN = {"pendiente_aprobacion": "decidir", "analizando": "curso", "verificando": "curso",
                  "aplicando": "curso", "aplicado": "aplicado", "error": "fallo", "fallo_aplicacion": "fallo"}

    @staticmethod
    def _celda_consumo(p) -> str:
        cl = p.get("claude") or {}
        t = cl.get("total") or {}
        if not cl.get("llamadas"):
            return '<td class="num" data-l="Consumo" data-v="0"><span class="muted">—</span></td>'
        d5 = (t.get("delta") or {}).get("five_hour")
        modelo = consumo.NOMBRE_MODELO.get(cl.get("modelo"), cl.get("modelo") or "")
        return (f'<td class="num" data-l="Consumo" data-v="{t.get("coste_usd") or 0}">{E(consumo.usd(t.get("coste_usd")))}'
                f'<div class="muted peq">{E(modelo)}{(", 5 h +" + E(consumo.pct(d5))) if d5 is not None else ""}</div></td>')

    def _tabla_planes(self, planes: list, id_: str, ctx) -> str:
        filas = []
        for p in planes:
            a = p.get("analisis") or {}
            c = p["componente"]
            destino = a.get("version_objetivo")
            salto = (V.version_salto(c["version"], destino) if destino
                     else f'<span class="mono">{E(c["version"])}</span> <span class="muted peq">sin versión objetivo</span>')
            n_ap = len(aprobados(p))
            cambios = f'{len(p["cambios"])}' + (f'<div class="muted peq">{V.cuantos(n_ap, "aprobado")}</div>' if n_ap else "")
            href = f"/plan/{p['id']}"
            boton = V.boton("Revisar" if p["estado"] == "pendiente_aprobacion" else "Ver", "secundario btn-sm", href=href)
            texto = f'{c["nombre"]} {c["version"]} {destino or ""} {c.get("app", "")} {p["id"]}'.lower()
            filas.append(
                f'<tr data-href="{E(href)}" data-texto="{E(texto)}" data-grupo="{self.GRUPO_PLAN.get(p["estado"], "otro")}">'
                f'<td class="td-n" data-v="{E(c["nombre"])}"><b><a href="{E(href)}">{E(c["nombre"])}</a></b>{self._app_txt(c, ctx)}</td>'
                f'<td data-l="Versión">{salto}</td>'
                f'<td data-l="Estado" data-v="{E(p["estado"])}">{V.estado_plan(p["estado"])}</td>'
                f'<td data-l="Verificación">{V.estado_verif((p.get("verificacion") or {}).get("estado"))}</td>'
                f'<td class="num mitad" data-l="Vulnerabilidades" data-v="{len(p["hallazgos"])}">{len(p["hallazgos"])}</td>'
                f'<td class="num mitad" data-l="Cambios" data-v="{len(p["cambios"])}">{cambios}</td>'
                f'{self._celda_consumo(p)}'
                f'<td data-l="Creado" data-v="{E(p.get("creado", ""))}"><span>{E(_hora(p.get("creado")))}</span></td>'
                f'<td class="accion">{boton}</td></tr>')
        cabecera = (V.th("Componente") + V.th("Versión actual → propuesta") + V.th("Estado") + V.th("Verificación")
                    + V.th("Vulns.", "num", "num", True) + V.th("Cambios", "num", "num", True)
                    + V.th("Consumo", "num", "num", True) + V.th("Creado", desc=True)
                    + "<th><span class='sr'>Acción</span></th>")
        return (f'<div class="tabla tabla-fija"><table id="{id_}" class="apila"><thead><tr>{cabecera}</tr></thead>'
                f'<tbody>{"".join(filas)}</tbody></table></div>')

    def _tarjeta_consumo(self, p) -> str:
        """Modelo, razonamiento, lo estimado antes de empezar y lo gastado de verdad (plan y equivalente API)."""
        cl = p["claude"]
        est, llamadas, t = cl.get("estimacion") or {}, cl.get("llamadas") or [], cl.get("total") or {}
        nombre_m = consumo.NOMBRE_MODELO.get(cl.get("modelo"), cl.get("modelo") or "—")
        nombre_e = consumo.NOMBRE_ESFUERZO.get(cl.get("esfuerzo"), cl.get("esfuerzo") or "—")
        filas = [f"<dt>Modelo</dt><dd>{E(nombre_m)} <span class='mono peq muted'>{E(cl.get('modelo') or '')}</span></dd>",
                 f"<dt>Razonamiento</dt><dd>{E(nombre_e)}</dd>"]
        barras = ""
        if llamadas:
            primera, ultima = llamadas[0], llamadas[-1]
            for k, nombre in consumo.VENTANAS.items():
                antes, despues = (primera.get("antes") or {}).get(k), (ultima.get("despues") or {}).get(k)
                if despues is not None and k in (t.get("delta") or {}):
                    antes = max(0.0, despues - t["delta"][k])
                reinicio = consumo.hora_reinicio((ultima.get("reinicio") or {}).get(k))
                barras += V.barra_uso(f"Ventana {nombre}" if k == "five_hour" else "Límite semanal", antes, despues,
                                      f"se reinicia {reinicio}" if reinicio else "")
            tk = t.get("tokens") or {}
            filas += [f"<dt>Llamadas</dt><dd>{len(llamadas)}"
                      f"{' (análisis + reintento)' if len(llamadas) > 1 else ''}</dd>",
                      f"<dt>Duración</dt><dd>{(t.get('duracion_s') or 0) / 60:.1f} min</dd>",
                      f"<dt>Tokens</dt><dd>{tk.get('entrada', 0) + tk.get('cache_escritura', 0) + tk.get('cache_lectura', 0):,} de entrada "
                      f"({tk.get('cache_lectura', 0):,} de caché) y "
                      f"{tk.get('salida', 0):,} de salida</dd>".replace(",", "."),
                      f"<dt>Si fuera por API</dt><dd><b>{E(consumo.usd(t.get('coste_usd')))}</b>"
                      f" <span class='muted peq'>no se cobra: va con tu plan</span></dd>"]
        if est:
            filas.append(f"<dt>Estimado antes</dt><dd>{E(consumo.usd(est.get('coste_usd')))}"
                         + "".join(f", {nombre} +{consumo.pct(est['plan'][k]['delta'])}"
                                   for k, nombre in (("five_hour", "5 h"), ("seven_day", "semana"))
                                   if (est.get("plan") or {}).get(k, {}).get("delta") is not None) + "</dd>")
        if not llamadas:
            barras = ('<p class="muted" style="margin:0 0 12px">'
                      + ("Claude está trabajando: el consumo real aparecerá al terminar."
                         if p["estado"] in TRANSITORIOS else "No hay datos de consumo de esta ejecución.") + "</p>")
        return V.tarjeta(barras + f'<dl class="dl" style="margin-top:16px">{"".join(filas)}</dl>',
                         "Consumo de Claude")

    def _tarjeta_uso_plan(self) -> str:
        """Estado actual del plan de Claude (última medición) y lo gastado por el vigilante."""
        g = self.v.gestor.consumo
        lim = g.limites()
        hist = g.datos.get("historial") or []
        if not hist and not lim["ventanas"]:
            return ""
        barras = "".join(
            V.barra_uso("Ventana de 5 horas" if k == "five_hour" else "Límite semanal", None,
                        (lim["ventanas"].get(k) or {}).get("uso"),
                        ("reiniciada desde la última medición" if (lim["ventanas"].get(k) or {}).get("reiniciada") else
                         f"se reinicia {consumo.hora_reinicio((lim['ventanas'].get(k) or {}).get('reinicio'))}"
                         if (lim["ventanas"].get(k) or {}).get("reinicio") else ""))
            for k in consumo.VENTANAS)
        hace7 = (dt.datetime.now() - dt.timedelta(days=7)).isoformat(timespec="seconds")
        semana = [h for h in hist if h.get("fecha", "") >= hace7]
        coste7 = sum(h.get("coste_usd") or 0 for h in semana)
        delta7 = sum((h.get("delta") or {}).get("seven_day", 0) for h in semana)
        medido = (_hora(dt.datetime.fromtimestamp(lim["fecha"]).isoformat(timespec="seconds"))
                  if lim.get("fecha") else "—")
        resumen = (f'<dl class="dl" style="margin-top:16px"><dt>Últimos 7 días</dt><dd>{V.cuantos(len(semana), "ejecución", "ejecuciones")}, '
                   f'+{consumo.pct(delta7)} del límite semanal</dd>'
                   f'<dt>Si fuera por API</dt><dd><b>{E(consumo.usd(coste7))}</b> en 7 días, '
                   f'{E(consumo.usd(sum(h.get("coste_usd") or 0 for h in hist)))} en total</dd>'
                   f'<dt>Medido</dt><dd>{E(medido)} <span class="muted peq">(se actualiza con cada ejecución; '
                   f'incluye tu uso de Claude fuera del vigilante)</span></dd></dl>')
        return V.tarjeta(barras + resumen, "Uso de tu plan de Claude")

    def correcciones(self, ctx):
        planes = self._datos(ctx)[2]
        activos = [p for p in planes if p["estado"] in ("pendiente_aprobacion", *TRANSITORIOS)]
        historial = [p for p in planes if p not in activos]
        if not planes:
            ayuda = ("Todavía no has pedido ninguna corrección. Ve a Componentes y "
                     "pulsa «Corregir con Claude» en el que quieras arreglar." if claude.disponible(self.v.cfg["claude"])
                     else "Inicia sesión en Claude Code o configura CLAUDE_CODE_OAUTH_TOKEN (claude setup-token) para poder pedirle correcciones a Claude.")
            cuerpo = V.tarjeta(V.vacio(ayuda, "llave", V.boton("Ir a Componentes", "secundario", href="/componentes")
                                       if claude.disponible(self.v.cfg["claude"])
                                       else V.boton("Configurar Claude", "secundario", href="/ajustes/claude")))
        else:
            en_curso = sum(1 for p in activos if p["estado"] in TRANSITORIOS)
            extra = (f'<span class="muted peq">{V.icono("refrescar", 14, "gira")} {en_curso} en curso: '
                     f'la página se actualiza sola</span>') if en_curso else ""
            cuerpo = V.tarjeta(self._tabla_planes(activos, "t-planes-activos", ctx) if activos
                               else V.vacio("Nada pendiente de tu decisión"),
                               f"Pendientes y en curso ({len(activos)})", extra)
            if historial:
                filtros = V.filtros("#t-planes", "Buscar componente, versión o plan", "correcciones", [
                    ("grupo", "aplicado", "check", "Aplicadas"), ("grupo", "fallo", "x", "Con fallo"),
                    ("grupo", "otro", "punto", "Rechazadas u obsoletas")], abajo=True)
                cuerpo += V.tarjeta(filtros + self._tabla_planes(historial, "t-planes", ctx)
                                    + V.sin_coincidencias("#t-planes", "Ninguna corrección coincide con estos filtros."),
                                    f"Historial ({len(historial)})")
        explic = V.tarjeta(
            '<p style="margin:0;max-width:80ch">Claude solo trabaja cuando se lo pides con «Corregir con Claude». Propone cambios '
            'concretos y justifica cada uno, y Patchwarden los prueba en una copia de la web. Tú apruebas o rechazas cada cambio. '
            'Solo entonces se aplica, con copia de seguridad y con la opción de revertir.</p>', "Cómo funciona")
        cuerpo += self._tarjeta_uso_plan()
        return self.envolver("Correcciones", cuerpo + explic, "/correcciones", ctx,
                             subtitulo="Lo que has pedido corregir a Claude, para revisar, aprobar, aplicar o revertir.",
                             acciones=self._boton_resolver_app(ctx),
                             refrescar=5 if any(p["estado"] in TRANSITORIOS for p in planes) else 0)

    # ------------------------------------------------------------------ detalle de un plan
    def plan(self, id_, ctx):
        p = self.v.gestor.planes.obtener(id_)
        if not p:
            return None
        a, ver, ap = p.get("analisis") or {}, p.get("verificacion") or {}, p.get("aplicacion") or {}
        ent = a.get("entendimiento") or {}
        c = p["componente"]
        abierto = p["estado"] == "pendiente_aprobacion"
        partes = [self._pasos(p)]

        # barra de decisión
        n_ap, n_pe = len(aprobados(p)), len(pendientes(p))
        n_re = sum(1 for x in p["cambios"] if x.get("decision") == "rechazado")
        if abierto and p["cambios"]:
            res_ap, res_todo = self._resumen_aplicar(p, aprobados(p)), self._resumen_aplicar(p, p["cambios"])
            botones = [f'''<form method="post" action="/api/plan/{p["id"]}/todo" data-confirmar="No se aplicará nada. Esta decisión cierra el plan." data-titulo="Rechazar todo" data-boton="Rechazar todo" data-tono="btn-rojo">
<input type="hidden" name="decision" value="rechazado">{V.boton("Rechazar todo", "peligro", "x")}</form>''']
            if n_ap:
                botones.append(f'''<form method="post" action="/api/plan/{p["id"]}/aplicar" data-confirmar="Se modificará el código de la web desplegada."{res_ap}
data-titulo="Aplicar {V.cuantos(n_ap, "cambio aprobado", "cambios aprobados")}" data-boton="Aplicar ahora" data-tono="btn-ok">
{V.boton(f"Aplicar {V.cuantos(n_ap, 'cambio aprobado', 'cambios aprobados')}", "ok", "play")}</form>''')
            botones.append(f'''<form method="post" action="/api/plan/{p["id"]}/todo" data-confirmar="Se aprobarán todos los cambios y se modificará ya el código de la web desplegada."{res_todo} data-titulo="Aprobar todo y aplicar"
data-boton="Aprobar y aplicar" data-tono="btn-ok"><input type="hidden" name="decision" value="aprobado">
{V.boton("Aprobar todo y aplicar", "primario", "check")}</form>''')
            partes.append(f'''<div class="decision"><div class="resumen"><span><b>{len(p["cambios"])}</b> {"cambio propuesto" if len(p["cambios"]) == 1 else "cambios propuestos"}</span>
<span><b>{n_ap}</b> aprobados</span><span><b>{n_re}</b> rechazados</span><span><b>{n_pe}</b> sin decidir</span></div>
<div class="top-x">{"".join(botones)}</div></div>''')
        elif p["estado"] in ("aplicado", "fallo_aplicacion"):
            partes.append(f'''<div class="decision"><div class="resumen"><span>{V.estado_plan(p["estado"])}</span>
<span>Aplicado por <b>{E(ap.get("por", ""))}</b> el {E(_hora(ap.get("inicio")))}</span></div>
<form method="post" action="/api/plan/{p["id"]}/revertir" data-confirmar="La web volverá a la versión anterior y sus vulnerabilidades volverán a estar activas."{self._resumen_revertir(p)} data-titulo="Revertir cambios" data-boton="Revertir"
data-tono="btn-rojo">{V.boton("Revertir a como estaba", "peligro", "deshacer")}</form></div>''')

        if p.get("no_cubiertos"):
            partes.append(f'''<div class="banner banner-aviso">{V.icono("alerta", 20)}<div><b>La versión propuesta no corrige
todo</b><p>{E(a.get("version_objetivo", ""))} no incluye la corrección de: {E(", ".join(p["no_cubiertos"][:8]))}.
Valora una versión posterior antes de aprobar.</p></div></div>''')

        # columna principal: análisis + cambios
        fuentes = "".join(f'<li><a href="{E(f)}" target="_blank" rel="noopener">{E(f)}</a></li>'
                          for f in a.get("fuentes_consultadas", []))
        cubiertos = ", ".join(ent.get("cves_cubiertos") or [])
        analisis = V.tarjeta(f'''<p style="margin-top:0">{E(ent.get("resumen", "Claude está analizando…"))}</p>
<dl class="dl"><dt>Afecta a</dt><dd>{E(ent.get("version_afectada", "—"))}</dd>
<dt>Corregido en</dt><dd>{E(ent.get("version_corregida", "—"))}</dd>
<dt>Exposición</dt><dd>{E(ent.get("exposicion", "—"))}</dd>
<dt>Estrategia</dt><dd>{E(a.get("estrategia", "—"))}</dd>
{f"<dt>CVE principales</dt><dd class='mono peq'>{E(cubiertos)}</dd>" if cubiertos else ""}</dl>
{f'<details><summary>Fuentes consultadas</summary><div><ul>{fuentes}</ul></div></details>' if fuentes else ""}''',
                             "Qué ha entendido Claude")
        cambios = "".join(self._tarjeta_cambio(p, x, abierto) for x in p["cambios"])
        principal = analisis + cambios

        # columna lateral: verificación, compatibilidad, aplicación, vulnerabilidades, registro
        lateral = [V.tarjeta(self._timeline(ver.get("pasos")) + self._deprecaciones(ver) + self._previas(p),
                             "Verificación en copia", V.estado_verif(ver.get("estado")))]
        if p.get("claude"):
            lateral.append(self._tarjeta_consumo(p))
        compat = []
        for clave in ("compatibilidad", "compatibilidad_objetivo"):
            for aviso in (p.get(clave) or {}).get("avisos", []):
                if aviso not in compat:
                    compat.append(aviso)
        opciones = (p.get("compatibilidad") or {}).get("opciones") or {}
        nombres_op = {"minima_segura": "Mínima segura", "ultima_misma_mayor": "Última de esta versión mayor",
                      "ultima": "Última estable", "ultima_misma_rama": "Última de la rama"}
        ops = "".join(f"<dt>{E(nombres_op.get(k, k))}</dt><dd class='mono'>{E(str(v))}</dd>" for k, v in opciones.items() if v)
        lateral.append(V.tarjeta(("".join(f'<div class="callout">{V.icono("alerta", 16)}<div>{E(x)}</div></div>'
                                          for x in compat) or '<p class="muted" style="margin:0">Sin avisos.</p>')
                                 + (f'<dl class="dl" style="margin-top:16px">{ops}</dl>' if ops else ""),
                                 "Compatibilidad (automática)"))
        if ap:
            r = ap.get("respaldo") or {}
            lateral.append(V.tarjeta(self._timeline(ap.get("pasos")) +
                                     (f'<p class="muted peq" style="margin:12px 0 0">Copia de seguridad: '
                                      f'<span class="mono">{E(r.get("carpeta", "—"))}</span>'
                                      f'{("<br>Imágenes: " + E(", ".join(r.get("imagenes", [])))) if r.get("imagenes") else ""}</p>'),
                                     "Aplicación", V.pill(ap.get("estado", ""), "ok" if ap.get("estado") == "aplicado"
                                                          else "mal" if "fallo" in ap.get("estado", "") else "neutro")))
        vulns = "".join(f'''<tr><td data-v="{ORDEN_SEVERIDAD.get(h["severidad"], 0)}">{V.sev(h["severidad"])}</td>
<td><span class="mono">{self._enlace_cve(h)}</span>{self._tags(h)}</td>
<td class="num" data-v="{h.get("cvss") or 0}">{h.get("cvss") or "—"}</td></tr>'''
                        for h in sorted(p["hallazgos"], key=lambda h: -(h.get("cvss") or 0))[:40])
        lateral.append(V.tarjeta(f'<details><summary>Ver las {len(p["hallazgos"])} vulnerabilidades</summary><div>'
                                 f'<table><thead><tr>{V.th("Gravedad", "num")}{V.th("CVE")}{V.th("CVSS", "num", "num")}</tr></thead>'
                                 f'<tbody>{vulns}</tbody></table></div></details>',
                                 "Vulnerabilidades que cubre"))
        registro = "".join(f'<li><div class="tl-i">{V.icono("punto", 12)}</div><div class="tl-c"><b>{E(r["evento"])}</b>'
                           f'<p>{E(_hora(r["fecha"]))}, {E(r["por"])}</p></div></li>' for r in reversed(p["registro"]))
        lateral.append(V.tarjeta(f'<ul class="tl">{registro}</ul>', "Registro (auditoría)"))

        partes.append(f'<div class="grid g2b"><div class="col">{principal}</div>'
                      f'<div class="col">{"".join(lateral)}</div></div>')
        titulo = f"{c['nombre']} {c['version']}" + (f" → {a['version_objetivo']}" if a.get("version_objetivo") else "")
        sub = (f'{V.estado_plan(p["estado"])}{("<span>App <b>" + E(c["app"]) + "</b></span>") if c.get("app") else ""}'
               f'<span>{V.cuantos(len(p["hallazgos"]), "vulnerabilidad", "vulnerabilidades")}</span>'
               f'<span>Creado el {E(_hora(p["creado"]))}</span><span>Plan {E(p["id"])}</span>')
        return self.envolver(titulo, "".join(partes), "/correcciones", ctx, subtitulo=sub,
                             refrescar=4 if p["estado"] in TRANSITORIOS else 0, migas=[("Correcciones", "/correcciones")])

    @staticmethod
    def _ficheros(p, cambios: list) -> list[str]:
        """Ficheros que tocan esos cambios (los verificados si los hay), sin repetir."""
        por = (p.get("verificacion") or {}).get("por_cambio") or {}
        return sorted({str(f) for c in cambios for f in (por.get(str(c["n"]), {}).get("ficheros") or c.get("ficheros") or [])})

    def _resumen_aplicar(self, p, cambios: list) -> str:
        riesgos = [V.RIESGO.get(c["riesgo_nivel"], (c["riesgo_nivel"],))[0].lower() for c in cambios]
        return V.resumen_dialogo([
            ("App", p["componente"].get("app") or ""),
            ("Cambios", [f'{c["n"]}. {c["titulo"]} ({x})' for c, x in zip(cambios, riesgos)]),
            ("Ficheros", self._ficheros(p, cambios), "mono"),
            ("Antes", "Copia de seguridad de los ficheros y de las imágenes"),
            ("Después", "Se comprueba que la web responde; si no, se restaura lo anterior sola")])

    def _resumen_revertir(self, p) -> str:
        c, ap = p["componente"], p.get("aplicacion") or {}
        destino = (p.get("analisis") or {}).get("version_objetivo") or ""
        return V.resumen_dialogo([
            ("App", c.get("app") or ""), ("Componente", c["nombre"]),
            ("Versión", f'{destino} → {c["version"]}' if destino else c["version"], "mono"),
            ("Ficheros", self._ficheros(p, aprobados(p)), "mono"),
            ("Copia", (ap.get("respaldo") or {}).get("carpeta") or "", "mono"),
            ("Después", "Se vuelve a desplegar la versión anterior")])

    def _pasos(self, p):
        e = p["estado"]
        ver = (p.get("verificacion") or {}).get("estado")
        ap = (p.get("aplicacion") or {}).get("estado")
        orden = ["analizando", "verificando", "pendiente_aprobacion", "aplicando"]
        idx = orden.index(e) if e in orden else 4
        def estado(i):
            if e == "error":
                return "fallo" if i == 0 else ""
            if i == 1 and ver == "fallo" and idx > 1:
                return "fallo"
            if i == 3 and e == "fallo_aplicacion":
                return "fallo"
            if i == 2 and e == "rechazado":
                return "hecho"
            if i == 3 and e in ("rechazado", "obsoleto"):
                return ""
            return "hecho" if i < idx else "actual" if i == idx else ""
        if e == "sin_cambios":
            return '<ol class="pasos-plan">' + "".join(
                f'<li class="paso {"hecho" if i == 0 else ""}">{V.icono("check" if i == 0 else icono, 18)}'
                f'<b>{E(t)}</b><small>{E(sub)}</small></li>' for i, (t, sub, icono) in enumerate([
                    ("Análisis", "Claude no propone cambios", "robot"), ("Verificación", "Nada que verificar", "capas"),
                    ("Tu decisión", "Nada que decidir", "candado"), ("Aplicación", "No hay cambios", "play")])) + "</ol>"
        decision = {"rechazado": "Rechazado", "obsoleto": "Ya no hace falta"}.get(e)
        datos = [("Análisis", "Claude propone cambios", "robot"),
                 ("Verificación", V.ESTADOS_VERIF.get(ver, ("En una copia",))[0] if ver else "En una copia", "capas"),
                 ("Tu decisión", decision or ("Esperando" if e == "pendiente_aprobacion" else "Aprobar o rechazar"), "candado"),
                 ("Aplicación", {"aplicado": "Aplicado y comprobado", "revertido": "Revertido tras fallar",
                                 "revertido_con_problemas": "Revertido con problemas",
                                 "fallo": "No se pudo aplicar"}.get(ap, "Con copia de seguridad")
                  if e not in ("revertido",) else "Revertido a petición", "play")]
        html_ = []
        for i, (t, s, ic) in enumerate(datos):
            st = estado(i)
            sim = V.icono({"hecho": "check", "fallo": "x"}.get(st, ic), 18)
            act = ' aria-current="step"' if st == "actual" else ""
            html_.append(f'<li class="paso {st}"{act}>{sim}<b>{E(t)}</b><small>{E(s)}</small></li>')
        return f'<ol class="pasos-plan">{"".join(html_)}</ol>'

    def _tarjeta_cambio(self, p, c, abierto):
        ver = p.get("verificacion") or {}
        vc = (ver.get("por_cambio") or {}).get(str(c["n"]), {})
        txt_v, tono_v = estado_verificacion_cambio(p, c)
        riesgo_t, riesgo_tono = V.RIESGO.get(c["riesgo_nivel"], (c["riesgo_nivel"], "neutro"))
        listas = "".join(
            f'<div><h3>{t}</h3><ul>{"".join(f"<li>{E(x)}</li>" for x in c.get(k) or [])}</ul></div>'
            if c.get(k) else f'<div><h3>{t}</h3><p class="muted">Ninguna conocida</p></div>'
            for t, k in (("Incompatibilidades", "breaking_changes"), ("Dependencias", "dependencias"),
                         ("Deprecaciones", "deprecaciones")))
        ficheros = vc.get("ficheros") or c.get("ficheros") or []
        comandos = "".join(f'<div class="callout callout-info">{V.icono("play", 16)}<div><span class="mono">{E(x["comando"])}</span>'
                           f' terminó con código {x["codigo"]}</div></div>' for x in vc.get("comandos", []))
        diff_final = vc.get("diff_final")
        diffs = (f'<details {"open" if not abierto else ""}><summary>{V.icono("fichero", 15)}Cambios en el código '
                 f'({"verificados" if diff_final else "propuestos"}) en {V.cuantos(len(ficheros), "fichero")}</summary><div>'
                 f'{V.diff(diff_final or c.get("diff") or "")}</div></details>')
        if diff_final and c.get("diff") and c.get("diff").strip() != diff_final.strip():
            diffs += (f'<details><summary>{V.icono("robot", 15)}Diff original propuesto por Claude</summary>'
                      f'<div>{V.diff(c["diff"])}</div></details>')
        clase = c.get("decision") or ""
        if c.get("decision"):
            ok = c["decision"] == "aprobado"
            pie = (f'<div class="decidido {"ok" if ok else "no"}">{V.icono("check" if ok else "x", 17)}'
                   f'{"Aprobado" if ok else "Rechazado"}</div><span class="muted peq">por {E(c.get("decidido_por") or "")}'
                   f' el {E(_hora(c.get("decidido_en")))}</span>')
        elif abierto:
            pie = (f'<span class="muted peq">Decide sobre este cambio por separado</span>'
                   f'<form method="post" action="/api/plan/{p["id"]}/decidir"><input type="hidden" name="n" value="{c["n"]}">'
                   f'{V.boton("Rechazar", "peligro", "x", attrs="name=decision value=rechazado")}'
                   f'{V.boton("Aprobar", "ok", "check", attrs="name=decision value=aprobado")}</form>')
        else:
            pie = '<span class="muted peq">Sin decisión</span>'
        depende = (f'<span class="pill">Necesita el cambio {", ".join(map(str, c["depende_de"]))}</span>'
                   if c.get("depende_de") else "")
        return f'''<section class="card cambio {clase}"><div class="cambio-h"><small>Cambio {c["n"]} de {len(p["cambios"])}: {E(V.TIPO_CAMBIO.get(c["tipo"], c["tipo"]))}</small>
<h2>{E(c["titulo"])}</h2><div class="chips">{V.pill(riesgo_t, riesgo_tono)}{V.pill(txt_v, tono_v)}{depende}</div></div>
<div class="card-b"><div class="just"><div><h3>Qué arregla</h3><p>{E(c["que_arregla"])}</p></div>
<div><h3>Por qué es correcto</h3><p>{E(c["por_que_es_correcto"])}</p></div>
<div><h3>Riesgo</h3><p>{E(c["riesgo_detalle"])}</p></div></div>
<div class="revertir"><h3>Cómo revertir</h3><p>{E(c["como_revertir"])}</p></div>
<div class="compat">{listas}</div>
{comandos}{diffs}</div><div class="cambio-f">{pie}</div></section>'''

    @staticmethod
    def _timeline(pasos):
        if not pasos:
            return '<p class="muted" style="margin:0">Todavía no hay resultados.</p>'
        out = []
        for x in pasos:
            tono = "tl-ok" if x["ok"] else "tl-mal" if x["ok"] is False else ""
            ic = "check" if x["ok"] else "x" if x["ok"] is False else "info"
            salida = (f'<details><summary>Ver salida</summary><pre>{E(x.get("salida", ""))}</pre></details>'
                      if x.get("salida") else "")
            out.append(f'<li class="{tono}"><div class="tl-i">{V.icono(ic, 13)}</div><div class="tl-c">'
                       f'<b>{E(x["paso"])}</b><p>{E(x.get("detalle", ""))}</p>{salida}</div></li>')
        return f'<ul class="tl">{"".join(out)}</ul>'

    @staticmethod
    def _deprecaciones(ver):
        if not ver.get("deprecaciones"):
            return ""
        return ('<div style="margin-top:12px">' + "".join(
            f'<div class="callout">{V.icono("alerta", 16)}<div>{E(d)}</div></div>'
            for d in ver["deprecaciones"][:6]) + "</div>")

    def _previas(self, p):
        out = []
        intento = (p.get("verificacion") or {}).get("intento_previo")
        if intento:
            out.append(f'<details><summary>Primer intento: {E(V.ESTADOS_VERIF.get(intento["estado"], (intento["estado"],))[0])}'
                       f' (Claude lo corrigió)</summary><div>{self._timeline(intento["pasos"])}</div></details>')
        for x in p.get("verificaciones_previas") or []:
            if x:
                out.append(f'<details><summary>Verificación anterior del {E(_hora(x.get("fecha")))} '
                           f'(cambios {", ".join(map(str, x.get("cambios_verificados") or []))})</summary>'
                           f'<div>{self._timeline(x.get("pasos"))}</div></details>')
        return "".join(out)

    # ------------------------------------------------------------------ mantenimiento
    def mantenimiento(self, ctx):
        m = self.v.mant.info()
        criticos = sorted((h for h in self.v.estado.get("hallazgos", {}).values() if h["critico"]),
                          key=lambda h: (not h.get("kev"), -(h.get("cvss") or 0)))
        explotadas = sum(1 for h in criticos if h.get("kev"))
        apps = list(self._resumen_apps())
        afectadas = (f"Afecta a todas las webs que sirve este servidor ({', '.join(apps)})." if len(apps) > 1
                     else "Afecta a la web entera.")
        if m["activo"]:
            estado = (f'<div class="estado-web"><div class="ew-i ew-off">{V.icono("power", 24)}</div><div>'
                      f'<b>La web está en modo mantenimiento</b><span class="muted">{E(m.get("motivo", ""))}</span>'
                      f'<span class="muted peq">Desde {E(_hora(m.get("desde")))} por {E(m.get("por", ""))}</span></div></div>')
            form = (f'<form method="post" action="/api/mantenimiento" data-confirmar="La web volverá a atender a los '
                    f'visitantes con normalidad. Siguen sin corregir {V.cuantos(len(criticos), "vulnerabilidad crítica", "vulnerabilidades críticas")}'
                    f'{f", {V.cuantos(explotadas, 'explotada')} activamente" if explotadas else ""}." '
                    f'data-titulo="Volver a poner la web en línea" data-boton="Poner en línea">'
                    f'<input type="hidden" name="accion" value="desactivar">{V.boton("Volver a poner en línea", "ok", "pulso")}</form>')
        else:
            estado = (f'<div class="estado-web"><div class="ew-i ew-on">{V.icono("pulso", 24)}</div><div>'
                      f'<b>La web está en línea</b><span class="muted">Sirviendo con normalidad</span></div></div>')
            form = (f'<form method="post" action="/api/mantenimiento" data-confirmar="Todos los visitantes verán la página '
                    f'de mantenimiento (HTTP 503) hasta que la vuelvas a poner en línea. {afectadas} '
                    f'Sin corregir: {V.cuantos(len(criticos), "vulnerabilidad crítica", "vulnerabilidades críticas")}'
                    f'{f", {V.cuantos(explotadas, 'explotada')} activamente" if explotadas else ""}." data-titulo="Poner la web en '
                    f'mantenimiento" data-boton="Activar mantenimiento" data-tono="btn-rojo">'
                    f'<input type="hidden" name="accion" value="activar">{V.boton("Poner en mantenimiento", "rojo", "power")}</form>')
        filas = "".join(
            f'<tr><td data-l="Gravedad" data-v="{1 if h.get("kev") else 0}">{V.sev(h["severidad"])}</td>'
            f'<td data-l="CVE"><span><span class="mono">{self._enlace_cve(h)}</span>{self._tags(h)}</span></td>'
            f'<td data-l="Componente" data-v="{E(h["nombre"])}"><span><b>{E(h["nombre"])}</b> <span class="mono muted">{E(h["version"])}</span></span>'
            f'{self._app_txt(h, ctx)}</td><td class="num" data-l="CVSS" data-v="{h.get("cvss") or 0}">{h.get("cvss") or "—"}</td></tr>'
            for h in criticos[:12])
        tabla = (f'<div class="tabla"><table class="apila"><thead><tr>{V.th("Gravedad", "num")}{V.th("CVE")}{V.th("Componente")}'
                 f'{V.th("CVSS", "num", "num")}</tr></thead><tbody>{filas}</tbody></table></div>')
        if len(criticos) > 12:
            tabla += (f'<div class="mas">{V.boton(f"Ver las {len(criticos)} críticas", "secundario", href="/vulnerabilidades?sev=CRITICA")}</div>')
        modo = self.v.cfg["mantenimiento"].get("modo", "manual")
        texto_modo, tono_modo = {"off": ("Desactivado", "neutro"), "manual": ("Manual: te avisa y tú decides", "info"),
                                 "auto": ("Automático ante críticas explotadas", "aviso")}.get(modo, (modo, "neutro"))
        cuerpo = (V.tarjeta(f'<div class="fila-estado">{estado}{form}</div>')
                  + '<div class="grid g2">'
                  + V.tarjeta(tabla if filas else V.vacio("No hay vulnerabilidades críticas abiertas"),
                              f"Vulnerabilidades críticas abiertas ({len(criticos)})",
                              V.pill(V.cuantos(explotadas, "explotada"), "mal", icono_nombre="alerta") if explotadas else "")
                  + V.tarjeta(f'<dl class="dl"><dt>Modo</dt><dd>{V.pill(texto_modo, tono_modo)}</dd>'
                              f'<dt>Alcance</dt><dd>{E(afectadas)}</dd></dl><p class="muted" style="margin-bottom:0">'
                              'El vigilante crea un fichero bandera en un volumen compartido con el servidor web; '
                              'nginx responde 503 con una página de mantenimiento mientras exista. No se para ni se toca '
                              'ningún contenedor.</p>', "Cómo funciona")
                  + "</div>")
        return self.envolver("Mantenimiento", cuerpo, "/mantenimiento", ctx,
                             subtitulo="Corta el acceso a la web mientras corriges algo crítico. Afecta al servidor entero, no a una app.")



def arrancar(vigilante, puerto: int, host: str | None = None, extension=None):
    """extension: objeto opcional con get(manejador, ruta, query, panel, ctx) y
    post(manejador, ruta, form) para rutas /demo/… (lo usa el modo demo).
    Devuelven (codigo, cuerpo[, tipo]) o ("redirigir", url)."""
    panel = Panel(vigilante)
    cfg_panel = vigilante.cfg["panel"]
    host = host or cfg_panel.get("host") or "0.0.0.0"
    limite = LimiteIntentos()
    limite_altas = LimiteIntentos()
    cuenta = panel.cuenta

    class Manejador(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            log.debug("panel: " + fmt, *a)

        def _ip(self) -> str:
            # la cabecera del túnel/proxy solo se cree si la conexión viene de la propia red (el proxy);
            # si no, cualquiera podría cambiarla en cada intento y saltarse el bloqueo
            directa = self.client_address[0]
            try:
                local = ipaddress.ip_address(directa).is_private or ipaddress.ip_address(directa).is_loopback
            except ValueError:
                local = False
            return (self.headers.get("CF-Connecting-IP") if local else None) or directa

        # -------- sesión (cookie) o token de API (scripts)
        def _sid(self) -> str:
            return _cookie(self.headers, "pw_sesion")

        def _sesion(self) -> dict | None:
            return cuenta.sesion(self._sid())

        def _https(self) -> bool:
            return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https" or \
                '"https"' in (self.headers.get("CF-Visitor") or "")

        def _cookie_sesion(self, sid: str, borrar=False) -> str:
            seguro = "; Secure" if self._https() else ""
            if borrar:
                return f"pw_sesion=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{seguro}"
            return f"pw_sesion={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{seguro}"

        def _bloqueado(self) -> bool:
            espera = limite.restante(self._ip())
            if espera:
                self._extra = [("Retry-After", str(espera))]
                self._enviar(429, V.pagina_acceso("Acceso bloqueado un momento",
                             V.boton("Volver a intentarlo", "secundario", href="/entrar"),
                             f"Demasiados intentos. Prueba de nuevo en {espera} s."))
                return True
            return False

        def _ctx(self, q=None, ses=None):
            q = q or {}
            conocidas = panel._resumen_apps()
            app = urllib.parse.unquote(q["app"]) if "app" in q else urllib.parse.unquote(_cookie(self.headers, "vigilante_app"))
            app = app if app in conocidas else ""
            if "app" in q:
                self._extra = [("Set-Cookie", f"vigilante_app={urllib.parse.quote(app)}; Path=/; SameSite=Strict; Max-Age=31536000")]
            return {"msg": q.get("msg", ""), "pide_token": False, "app": app,
                    "csrf": (ses or {}).get("csrf", ""), "usuario": cuenta.usuario if ses else ""}

        # -------- páginas de acceso
        def _pagina_inicial(self, error="", codigo=201):
            cuerpo = ('<form method="post" action="/configuracion-inicial">'
                      '<label class="campo"><span>Código de configuración</span><input name="codigo" required '
                      'autocomplete="off" spellcheck="false"><span class="ayuda">Está en el log del contenedor '
                      '(<code>docker compose logs vigilante</code>) y en <code>codigo-inicial.txt</code> dentro de '
                      'la carpeta de datos.</span></label>'
                      '<label class="campo"><span>Usuario</span><input name="usuario" required autocomplete="username"></label>'
                      '<label class="campo"><span>Contraseña</span><input type="password" name="clave" minlength="12" '
                      'required autocomplete="new-password"><span class="ayuda">Al menos 12 caracteres.</span></label>'
                      '<label class="campo"><span>Repite la contraseña</span><input type="password" name="clave2" '
                      'minlength="12" required autocomplete="new-password"></label>'
                      + V.boton("Crear la cuenta y entrar", "primario") + '</form>')
            self._enviar(200 if codigo == 201 else codigo, V.pagina_acceso(
                "Crea tu cuenta", cuerpo, error,
                "Es la única cuenta del panel. Solo quien tenga el código del log puede crearla."))

        def _pagina_entrar(self, volver="/", error="", codigo=200):
            cuerpo = (f'<form method="post" action="/entrar"><input type="hidden" name="volver" '
                      f'value="{E(volver_seguro(volver), quote=True)}">'
                      '<label class="campo"><span>Usuario</span><input name="usuario" required autofocus '
                      'autocomplete="username"></label>'
                      '<label class="campo"><span>Contraseña</span><input type="password" name="clave" required '
                      'autocomplete="current-password"></label>'
                      + V.boton("Entrar", "primario") + '</form>')
            self._enviar(codigo, V.pagina_acceso("Entrar", cuerpo, error))

        def _responder_ext(self, r):
            if r[0] == "redirigir":
                return self._redirigir(r[1])
            self._enviar(r[0], r[1], *(r[2:] or ["text/html; charset=utf-8"]))

        def _redirigir(self, url, cookie=None):
            self.send_response(303)
            self.send_header("Location", url)
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()

        def _enviar(self, codigo, cuerpo, tipo="text/html; charset=utf-8"):
            datos = cuerpo.encode() if isinstance(cuerpo, str) else cuerpo
            self.send_response(codigo)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(datos)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Cache-Control", "no-store")
            for k, v in getattr(self, "_extra", []):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(datos)

        def _no_encontrado(self, ctx):
            cuerpo = V.tarjeta(V.vacio("Esta página no existe.", "info",
                                       V.boton("Ir a la vista general", "secundario", href="/")))
            self._enviar(404, panel.envolver("No encontrado", cuerpo, "", ctx))

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            ruta = url.path.rstrip("/") or "/"
            q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query, keep_blank_values=True).items()}
            if ruta == "/salud":
                return self._enviar(200, "ok", "text/plain")
            if ruta.startswith("/api/agente/"):
                return api_agente.get(self, ruta, vigilante.registro)
            api = panel.token_ok(self.headers.get("X-Token", ""))
            if not cuenta.existe() and not api:
                if ruta == "/configuracion-inicial":
                    return self._pagina_inicial()
                return self._redirigir("/configuracion-inicial")
            if ruta in ("/configuracion-inicial", "/entrar"):
                if self._sesion() or not cuenta.existe():
                    return self._redirigir("/")
                if ruta == "/entrar":
                    return self._pagina_entrar(q.get("volver", "/"))
                return self._redirigir("/entrar")
            ses = self._sesion()
            if not ses and not api:
                if ruta.startswith("/api/"):
                    return self._enviar(401, json.dumps({"error": "sin sesión"}), "application/json")
                return self._redirigir("/entrar?volver=" + urllib.parse.quote(self.path, safe=""))
            ctx = self._ctx(q, ses)
            if ruta == "/ajustes":
                return self._redirigir("/ajustes/general")
            if ruta.startswith("/ajustes/"):
                p = panel_ajustes.pagina(panel, ctx, ruta.split("/")[2])
                return self._enviar(200, p) if p else self._no_encontrado(ctx)
            if extension and ruta.startswith("/demo"):
                return self._responder_ext(extension.get(self, ruta, q, panel, ctx))
            paginas = {"/": panel.inicio, "/vulnerabilidades": panel.vulnerabilidades,
                       "/componentes": panel.componentes, "/correcciones": panel.correcciones,
                       "/mantenimiento": panel.mantenimiento}
            if ruta in paginas:
                return self._enviar(200, paginas[ruta](ctx))
            if ruta == "/api/estado":
                return self._enviar(200, json.dumps({**vigilante.estado, "mantenimiento": vigilante.mant.info()},
                                                    ensure_ascii=False), "application/json")
            if ruta == "/api/claude/estimacion":
                return self._enviar(200, json.dumps(panel.estimacion(q), ensure_ascii=False), "application/json")
            if ruta.startswith("/plan/"):
                try:
                    p = panel.plan(ruta.split("/")[2], ctx)
                except (ValueError, IndexError):
                    p = None
                return self._enviar(200, p) if p else self._no_encontrado(ctx)
            if ruta.startswith("/api/plan/") and ruta.endswith(".json"):
                try:
                    p = vigilante.gestor.planes.obtener(ruta.split("/")[3][:-5])
                except ValueError:
                    p = None
                return self._enviar(200, json.dumps(p, ensure_ascii=False), "application/json") if p \
                    else self._enviar(404, "No existe", "text/plain")
            self._no_encontrado(ctx)

        def do_POST(self):
            ruta = urllib.parse.urlparse(self.path).path
            if ruta.startswith("/api/agente/"):
                return api_agente.post(self, ruta, vigilante.registro, limite_altas, self._ip())
            largo = min(int(self.headers.get("Content-Length") or 0), 20_000)
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(largo).decode(),
                                                               keep_blank_values=True).items()}
            self._cookie = None
            if ruta == "/configuracion-inicial":
                return self._crear_cuenta(form)
            if ruta == "/entrar":
                return self._entrar(form)
            ses = self._sesion()
            if ses:
                # CSRF: el formulario tiene que traer el token de ESTA sesión
                if not hmac.compare_digest(form.get("csrf", ""), ses["csrf"]):
                    ctx = self._ctx({"msg": "La página había caducado: vuelve a intentarlo. No se ha hecho nada."}, ses)
                    return self._enviar(403, panel.envolver("Acción no válida", V.tarjeta(V.vacio(
                        "La petición no venía de esta sesión del panel.", "candado")), "", ctx))
            elif not panel.token_ok(form.get("token") or self.headers.get("X-Token", "")):
                if ruta == "/salir":
                    return self._redirigir("/entrar", self._cookie_sesion("", borrar=True))
                return self._enviar(403, "Hace falta iniciar sesión (o el token de API).", "text/plain; charset=utf-8")
            if ruta == "/salir":
                cuenta.cerrar(self._sid())
                return self._redirigir("/entrar", self._cookie_sesion("", borrar=True))
            if ruta.startswith("/ajustes/"):
                return self._accion_ajustes(ruta, form)
            if extension and ruta.startswith("/demo"):
                return self._responder_ext(extension.post(self, ruta, form))
            if ruta.startswith("/api/plan/"):
                return self._accion_plan(ruta, form)
            if ruta == "/api/mantenimiento":
                if form.get("confirmar") != "si":
                    msg = "Falta confirmar."
                elif form.get("accion") == "activar":
                    vigilante.mant.activar("activado a mano desde el panel", quien="panel")
                    vigilante.avisador.enviar("Web en mantenimiento", "Activado a mano desde el panel.", urgente=True)
                    msg = "La web está ahora en modo mantenimiento."
                else:
                    vigilante.mant.desactivar("panel")
                    vigilante.avisador.enviar("Web de nuevo en línea", "Mantenimiento desactivado desde el panel.")
                    msg = "La web vuelve a estar en línea."
                return self._redirigir(f"/mantenimiento?msg={urllib.parse.quote(msg)}", self._cookie)
            if ruta == "/api/claude/resolver":
                # Iniciar la resolución con Claude exige una acción explícita Y la confirmación del diálogo
                por = f"panel ({self._ip()})"
                if form.get("confirmar") != "si":
                    msg = "Falta confirmar: no se ha pedido nada a Claude."
                elif form.get("app"):
                    msg = vigilante.gestor.solicitar_app(form["app"], por, form.get("modelo"), form.get("esfuerzo"))
                else:
                    msg = vigilante.gestor.solicitar_componente(form.get("clave", ""), por, form.get("modelo"),
                                                                form.get("esfuerzo"))
                return self._redirigir(f"/correcciones?msg={urllib.parse.quote(msg)}", self._cookie)
            if ruta == "/api/escanear":
                if not vigilante.en_curso:
                    threading.Thread(target=vigilante.ciclo, args=("panel",), daemon=True).start()
                msg = "Análisis en marcha: la página se actualizará sola."
                volver = urllib.parse.urlparse(self.headers.get("Referer") or "/").path or "/"
                return self._redirigir(f"{volver}?msg={urllib.parse.quote(msg)}", self._cookie)
            self._enviar(404, "No encontrado", "text/plain")

        def _crear_cuenta(self, form):
            if cuenta.existe():
                return self._redirigir("/entrar")
            if self._bloqueado():
                return
            if form.get("clave", "") != form.get("clave2", ""):
                return self._pagina_inicial("Las dos contraseñas no coinciden.", 400)
            try:
                cuenta.crear(form.get("usuario", ""), form.get("clave", ""), codigo=form.get("codigo", ""))
            except ErrorCuenta as e:
                if "código" in str(e):
                    limite.fallo(self._ip())
                return self._pagina_inicial(str(e), 400)
            limite.acierto(self._ip())
            sid = cuenta.crear_sesion(self._ip(), self.headers.get("User-Agent", ""))
            msg = urllib.parse.quote("Cuenta creada. Configura aquí los avisos (Telegram, email…).")
            return self._redirigir(f"/ajustes/avisos?msg={msg}", self._cookie_sesion(sid))

        def _entrar(self, form):
            if not cuenta.existe():
                return self._redirigir("/configuracion-inicial")
            if self._bloqueado():
                return
            volver = volver_seguro(form.get("volver", "/"))
            if not cuenta.comprobar(form.get("usuario", ""), form.get("clave", "")):
                limite.fallo(self._ip())
                log.warning("Intento de acceso fallido al panel desde %s", self._ip())
                return self._pagina_entrar(volver, "Usuario o contraseña incorrectos.", 401)
            limite.acierto(self._ip())
            sid = cuenta.crear_sesion(self._ip(), self.headers.get("User-Agent", ""))
            return self._redirigir(volver, self._cookie_sesion(sid))

        def _accion_ajustes(self, ruta, form):
            accion = ruta.split("/")[2] if ruta.count("/") >= 2 else ""
            pestana = form.get("pestana", "general")
            try:
                if accion in ("guardar", "probar"):
                    cambiados = panel.ajustes.guardar(pestana, form)
                    if "general.nombre_web" in cambiados:
                        vigilante.avisador.web = vigilante.cfg["general"]["nombre_web"]
                    msg = (f"Guardado ({len(cambiados)} cambio(s)). Ya está en uso." if cambiados
                           else "No había nada que cambiar.")
                    if accion == "probar":
                        canal = form.get("canal", "")
                        if canal == "telegram":
                            fallo = vigilante.gestor.bot.probar()
                        elif canal in ("webhook", "email"):
                            fallo = vigilante.avisador.probar(canal)
                        else:
                            fallo = "Canal desconocido."
                        msg = (f"{msg} Prueba enviada por {canal}: comprueba que ha llegado." if not fallo
                               else f"{msg} La prueba por {canal} falló: {fallo}")
                elif accion == "clave":
                    pestana = "cuenta"
                    if form.get("nueva", "") != form.get("nueva2", ""):
                        msg = "Las dos contraseñas nuevas no coinciden. No se ha cambiado nada."
                    else:
                        cuenta.cambiar_clave(form.get("actual", ""), form.get("nueva", ""), self._sid())
                        msg = "Contraseña cambiada. Las demás sesiones se han cerrado."
                elif accion == "equipo-alta":
                    try:
                        codigo = vigilante.registro.crear_alta(form.get("nombre", ""))
                    except ErrorEquipo as e:
                        return self._redirigir(f"/ajustes/equipos?msg={urllib.parse.quote(str(e))}")
                    ctx = self._ctx({"msg": "Código creado: cópialo ahora, no se volverá a mostrar."}, self._sesion())
                    ctx["url_base"] = f"{'https' if self._https() else 'http'}://{self.headers.get('Host', '')}"
                    alta = {"nombre": form.get("nombre", "").strip().lower(), "codigo": codigo}
                    return self._enviar(200, panel_ajustes.pagina(panel, ctx, "equipos", alta))
                elif accion == "equipo-revocar":
                    pestana = "equipos"
                    if form.get("confirmar") != "si":
                        msg = "Falta confirmar: no se ha revocado nada."
                    else:
                        try:
                            vigilante.registro.revocar(form.get("id", ""))
                            msg = "Equipo revocado: su agente ya no puede conectarse."
                        except ErrorEquipo as e:
                            msg = str(e)
                elif accion == "sesiones":
                    pestana = "cuenta"
                    n = cuenta.cerrar_otras(self._sid())
                    msg = f"Se han cerrado {n} sesión(es)."
                else:
                    return self._enviar(404, "No encontrado", "text/plain")
            except (ErrorAjuste, ErrorCuenta) as e:
                msg = f"No se ha guardado: {e}"
            if pestana not in panel_ajustes.NOMBRES:
                pestana = "general"
            self._redirigir(f"/ajustes/{pestana}?msg={urllib.parse.quote(msg)}")

        def _accion_plan(self, ruta, form):
            partes = ruta.split("/")       # /api/plan/<id>/<accion>
            if len(partes) != 5:
                return self._enviar(404, "No encontrado", "text/plain")
            pid, accion = partes[3], partes[4]
            g, por = vigilante.gestor, f"panel ({self.client_address[0]})"
            try:
                if accion == "decidir":
                    msg = g.decidir(pid, int(form["n"]), form.get("decision", ""), por)
                elif accion == "todo" and form.get("decision") == "rechazado":
                    msg = (g.decidir(pid, None, "rechazado", por) if form.get("confirmar") == "si"
                           else "Falta confirmar.")
                elif accion == "todo" and form.get("decision") == "aprobado":
                    if form.get("confirmar") != "si":
                        msg = "Falta la confirmación: no se ha aprobado ni aplicado nada."
                    else:
                        g.decidir(pid, None, "aprobado", por)
                        msg = g.aplicar(pid, por)
                elif accion == "aplicar":
                    msg = g.aplicar(pid, por) if form.get("confirmar") == "si" else "Falta confirmar."
                elif accion == "revertir":
                    msg = g.revertir(pid, por) if form.get("confirmar") == "si" else "Falta confirmar."
                else:
                    return self._enviar(404, "Acción desconocida", "text/plain")
            except (KeyError, ValueError) as e:
                msg = f"Petición no válida: {e}"
            except Exception as e:  # noqa: BLE001
                log.exception("Error en acción del panel")
                msg = f"Error: {e}"
            self._redirigir(f"/plan/{urllib.parse.quote(pid)}?msg={urllib.parse.quote(msg)}", self._cookie)

    srv = ThreadingHTTPServer((host, puerto), Manejador)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log.info("Panel en http://%s:%d", host, puerto)
    return srv
