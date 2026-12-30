"""Capa visual del panel: estilos, iconos SVG, componentes y plantilla de página.

Sin dependencias ni recursos externos (todo va en línea), sin emoticonos: los estados se
representan con iconos SVG + texto, nunca solo con color.

Reglas del diseño:
  - La interfaz es neutra (tinta sobre papel). El color se reserva para gravedad y estado: crítica rojo,
    alta naranja, media amarillo, baja azul, ok verde. El violeta del logo solo marca foco, selección,
    enlaces y trabajo en curso.
  - Cada gravedad tiene además su forma: rombo, triángulo, cuadrado y círculo.
  - Las secciones no llevan caja; solo la llevan las cosas sobre las que se decide (cambios de un plan).
  - Todos los colores son variables CSS (CLARO / OSCURO) y los espacios, múltiplos de 4 px.
"""
from __future__ import annotations

import html
import json
import re
import urllib.parse

from . import consumo

E = html.escape

# ------------------------------------------------------------------ iconos (24x24, trazo)
_I = {
    "escudo": ['M12 3l7.5 3v5.2c0 4.6-3.1 8.6-7.5 9.8-4.4-1.2-7.5-5.2-7.5-9.8V6L12 3z', 'M9 12l2 2 4-4'],
    "resumen": ['M4 4h7v7H4z', 'M13 4h7v4h-7z', 'M13 10h7v10h-7z', 'M4 13h7v7H4z'],
    "alerta": ['M12 4l9.5 16.5h-19L12 4z', 'M12 10v4.5', 'M12 17.6v.1'],
    "caja": ['M20.5 7.5L12 3 3.5 7.5v9L12 21l8.5-4.5v-9z', 'M3.5 7.5L12 12l8.5-4.5', 'M12 12v9'],
    "llave": ['M15 7.5a4.5 4.5 0 1 1-3.4 7.4L5 21.5H2.5V19l6.6-6.6A4.5 4.5 0 0 1 15 7.5z', 'M16 9.5v.1'],
    "power": ['M12 3v8', 'M6.6 6.6a7.5 7.5 0 1 0 10.8 0'],
    "chat": ['M4 5h16v11H9l-5 4V5z', 'M8 9.5h8', 'M8 12.5h5'],
    "refrescar": ['M20 12a8 8 0 1 1-2.3-5.7', 'M20 4v5h-5'],
    "check": ['M5 12.5l4.5 4.5L19 7.5'],
    "x": ['M6.5 6.5l11 11', 'M17.5 6.5l-11 11'],
    "deshacer": ['M9 14L4 9l5-5', 'M4 9h10.5a5.5 5.5 0 0 1 0 11H11'],
    "flecha": ['M5 12h14', 'M13 6l6 6-6 6'],
    "reloj": ['M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 1 0 0-17z', 'M12 7.5V12l3 2'],
    "info": ['M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 1 0 0-17z', 'M12 11v5', 'M12 7.9v.1'],
    "externo": ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v6H4V6h6'],
    "buscar": ['M11 4a7 7 0 1 0 0 14 7 7 0 1 0 0-14z', 'M20 20l-4-4'],
    "play": ['M8 5l11 7-11 7V5z'],
    "fichero": ['M14 3H6.5v18h11V6.5L14 3z', 'M14 3v3.5h3.5', 'M9 12h6', 'M9 15.5h6'],
    "candado": ['M6 11h12v9.5H6z', 'M8.5 11V8a3.5 3.5 0 0 1 7 0v3'],
    "pulso": ['M3 12h4l2.5-6.5 5 13 2.5-6.5h4'],
    "capas": ['M12 4l9 4.5-9 4.5-9-4.5L12 4z', 'M3 13l9 4.5 9-4.5'],
    "robot": ['M6 8h12v10H6z', 'M12 4v4', 'M9.5 12.5v.1', 'M14.5 12.5v.1', 'M9.5 15.5h5', 'M3.5 12v3', 'M20.5 12v3'],
    "sol": ['M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 1 0 0-7z', 'M12 2.5v2', 'M12 19.5v2', 'M4.6 4.6l1.4 1.4', 'M18 18l1.4 1.4',
            'M2.5 12h2', 'M19.5 12h2', 'M4.6 19.4L6 18', 'M18 6l1.4-1.4'],
    "luna": ['M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z'],
    "globo": ['M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 1 0 0-17z', 'M3.5 12h17', 'M12 3.5c2.4 2.6 3.5 5.4 3.5 8.5s-1.1 5.9-3.5 8.5c-2.4-2.6-3.5-5.4-3.5-8.5s1.1-5.9 3.5-8.5z'],
    "orden": ['M8 4v16', 'M4.5 7.5L8 4l3.5 3.5', 'M16 20V4', 'M12.5 16.5L16 20l3.5-3.5'],
    "sube": ['M12 20V5', 'M6 11l6-6 6 6'],
    "menu": ['M4 7h16', 'M4 12h16', 'M4 17h16'],
    "punto": ['M12 10.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 1 0 0-3z'],
    "enviar": ['M4 12l16-7-6 16-3-7-7-2z'],
    "menos": ['M6 12h12'],
    "ajustes": ['M4 7h9', 'M17 7h3', 'M15 5v4', 'M4 17h3', 'M11 17h9', 'M9 15v4'],
    "salir": ['M14 4h5v16h-5', 'M10 8l-4 4 4 4', 'M6 12h10'],
    "usuario": ['M12 4a4 4 0 1 0 0 8 4 4 0 1 0 0-8z', 'M4.5 20a7.5 7.5 0 0 1 15 0'],
}


def icono(nombre: str, tam: int = 18, clase: str = "") -> str:
    trazos = "".join(f'<path d="{d}"/>' for d in _I.get(nombre, _I["punto"]))
    return (f'<svg class="ico {clase}" width="{tam}" height="{tam}" viewBox="0 0 24 24" fill="none" '
            f'stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" '
            f'aria-hidden="true">{trazos}</svg>')


# ------------------------------------------------------------------ etiquetas
SEVERIDADES = [("CRITICA", "Crítica"), ("ALTA", "Alta"), ("MEDIA", "Media"), ("BAJA", "Baja")]
NOMBRE_SEV = dict(SEVERIDADES) | {"DESCONOCIDA": "Sin puntuar"}
ESTADOS_PLAN = {
    "analizando": ("Claude analizando", "info"), "verificando": ("Verificando en copia", "info"),
    "pendiente_aprobacion": ("Esperando tu decisión", "aviso"), "aplicando": ("Aplicando", "info"),
    "aplicado": ("Aplicado", "ok"), "fallo_aplicacion": ("Falló al aplicar", "mal"),
    "revertido": ("Revertido", "neutro"), "rechazado": ("Rechazado", "neutro"),
    "obsoleto": ("Obsoleto", "neutro"), "error": ("Error", "mal"),
    "sin_cambios": ("Sin cambios propuestos", "neutro"),
}
ESTADOS_VERIF = {"ok": ("Verificación superada", "ok"), "solo_estatica": ("Solo verificación estática", "aviso"),
                 "parcial": ("Verificación parcial", "aviso"), "fallo": ("Verificación fallida", "mal"),
                 "en_curso": ("Verificando", "info")}
RIESGO = {"bajo": ("Riesgo bajo", "ok"), "medio": ("Riesgo medio", "aviso"), "alto": ("Riesgo alto", "mal")}
TIPO_CAMBIO = {"actualizar_dependencia": "Dependencia", "actualizar_imagen": "Imagen Docker",
               "configuracion": "Configuración", "codigo": "Código", "mitigacion_temporal": "Mitigación temporal"}
ICONO_TONO = {"ok": "check", "mal": "x", "aviso": "alerta", "info": "reloj", "neutro": "punto"}


def cuantos(n: int, uno: str, varios: str = "") -> str:
    """'1 cambio' / '3 cambios'."""
    return f"{n} {uno if n == 1 else varios or uno + 's'}"


def sev(s: str) -> str:
    """Gravedad = color + forma + texto (nunca solo color)."""
    return f'<span class="sev sev-{E(s)}"><i aria-hidden="true"></i>{E(NOMBRE_SEV.get(s, s))}</span>'


def pill(texto: str, tono: str = "neutro", con_icono=True, icono_nombre: str = "") -> str:
    ic = icono(icono_nombre or ICONO_TONO.get(tono, "punto"), 14) if con_icono else ""
    return f'<span class="pill pill-{tono}">{ic}{E(texto)}</span>'


def estado_plan(estado: str) -> str:
    t, tono = ESTADOS_PLAN.get(estado, (estado, "neutro"))
    return pill(t, tono)


def estado_verif(estado: str | None) -> str:
    if not estado:
        return pill("Sin verificar", "neutro")
    t, tono = ESTADOS_VERIF.get(estado, (estado, "neutro"))
    return pill(t, tono)


def boton(texto, tipo="secundario", icono_nombre=None, href=None, attrs="") -> str:
    """tipo: primario, secundario, ok, peligro, rojo o fila (discreto, para tablas); admite «… btn-sm»."""
    ic = icono(icono_nombre, 16) if icono_nombre else ""
    if href:
        return f'<a class="btn btn-{tipo}" href="{E(href)}" {attrs}>{ic}<span>{E(texto)}</span></a>'
    return f'<button class="btn btn-{tipo}" {attrs}>{ic}<span>{E(texto)}</span></button>'


def tarjeta(cuerpo: str, titulo: str = "", extra: str = "", clase: str = "", icono_nombre: str = "") -> str:
    """Sección con título. icono_nombre se acepta por compatibilidad: los títulos ya no llevan icono."""
    cab = ""
    if titulo or extra:
        cab = f'<div class="card-h"><h2>{E(titulo)}</h2><div class="card-x">{extra}</div></div>'
    return f'<section class="card {clase}">{cab}<div class="card-b">{cuerpo}</div></section>'


def cuentas_sev(cuenta: dict, ceros: bool = False) -> str:
    """Recuento por gravedad en línea: forma, color y número, con el nombre para lectores de pantalla."""
    return '<span class="cuentas">' + "".join(
        f'<span class="sev sev-{s}" title="{cuenta.get(s, 0)} {n.lower()}"><i aria-hidden="true"></i>{cuenta.get(s, 0)}'
        f'<span class="sr"> {n.lower()}</span></span>'
        for s, n in SEVERIDADES if cuenta.get(s) or ceros) + "</span>"


def barra_sev(cuenta: dict) -> str:
    """Barra apilada por gravedad con su leyenda en texto."""
    segs = "".join(f'<span class="seg-{s}" style="flex-grow:{cuenta[s]}"></span>' for s, _ in SEVERIDADES if cuenta.get(s))
    ley = "".join(f'<li class="sev sev-{s}"><i aria-hidden="true"></i>{cuantos(cuenta[s], n.lower())}</li>'
                  for s, n in SEVERIDADES if cuenta.get(s))
    return f'<div class="barra" aria-hidden="true">{segs}</div><ul class="barra-l">{ley}</ul>'


def contador_sev(n: int, s: str) -> str:
    """Número de vulnerabilidades de una gravedad para celdas de tabla; 0 en gris, sin color."""
    if not n:
        return '<span class="cnt cnt-0">0</span>'
    return f'<span class="cnt cnt-{s}" title="{n} {NOMBRE_SEV[s].lower()}"><i aria-hidden="true"></i>{n}</span>'


def version_salto(actual: str, ultima: str | None) -> str:
    """'8.1.2 → 8.1.31' si hay una más nueva; «al día» solo si se sabe cuál es la última."""
    if ultima and ultima != actual:
        return (f'<span class="version"><span class="de">{E(actual)}</span>{icono("flecha", 14)}'
                f'<span class="sr">última:</span><span class="a">{E(ultima)}</span></span>')
    return f'<span class="mono">{E(actual)}</span>' + (' <span class="muted peq">al día</span>' if ultima else "")


def th(texto: str, tipo: str = "texto", clase: str = "", desc: bool = False) -> str:
    """Cabecera ordenable (la ordenación la hace el JS de la página). desc: el primer clic ordena de mayor a menor."""
    c = f' class="{clase}"' if clase else ""
    d = " data-desc" if desc else ""
    return (f'<th{c} data-tipo="{tipo}"{d} aria-sort="none"><button type="button" class="ord">{E(texto)}'
            f'{icono("orden", 12, "o-no")}{icono("sube", 12, "o-si")}</button></th>')


def filtros(tabla: str, placeholder: str, unidad: str, chips: list[tuple[str, str, str, str]],
            abajo: bool = False) -> str:
    """Barra de búsqueda + chips para una tabla. chips = [(campo, valor, icono, texto)]: filtra las filas cuyo
    data-<campo> vale <valor>; varios chips del mismo campo se suman (O), de campos distintos se combinan (Y)."""
    ch = "".join(f'<button class="chip" type="button" data-campo="{E(c)}" data-valor="{E(v)}" aria-pressed="false">'
                 f'{icono(ic, 14)}{E(t)}</button>' for c, v, ic, t in chips)
    return (f'<div class="filtros" data-tabla="{E(tabla)}" data-unidad="{E(unidad)}">'
            f'<label class="buscar">{icono("buscar", 16)}<input type="search" placeholder="{E(placeholder)}" '
            f'aria-label="{E(placeholder)}"></label><div class="chips-f">{ch}</div>'
            f'<span class="contador" aria-live="polite"></span></div>')


def sin_coincidencias(tabla: str, texto: str) -> str:
    return (f'<div data-vacio-de="{E(tabla)}" hidden>'
            + vacio(texto, "buscar", boton("Quitar filtros", "secundario btn-sm", attrs='type="button" data-limpiar'))
            + "</div>")


def cargando(texto: str, filas: int = 6) -> str:
    """Estado de carga: mensaje y esqueleto de la tabla que va a aparecer."""
    esq = '<div class="esq-f"><i></i><i></i><i></i><i></i></div>' * filas
    return (f'<div class="carga" role="status"><p>{icono("refrescar", 16, "gira")}{E(texto)}</p>'
            f'<div class="esq" aria-hidden="true">{esq}</div></div>')


def error(texto: str, accion: str = "") -> str:
    return (f'<div class="vacio vacio-error" role="alert">{icono("alerta", 24)}<p>{E(texto)}</p>'
            f'{f"<div class=vacio-x>{accion}</div>" if accion else ""}</div>')


def vacio(texto: str, icono_nombre="check", accion: str = "") -> str:
    return (f'<div class="vacio">{icono(icono_nombre, 24)}<p>{E(texto)}</p>'
            f'{f"<div class=vacio-x>{accion}</div>" if accion else ""}</div>')


def resumen_dialogo(filas: list[tuple]) -> str:
    """Atributo data-resumen: lo que el diálogo de confirmación enseña en forma de lista.
    filas = [(etiqueta, texto o lista de textos[, "mono"])]; las vacías se omiten."""
    datos = [list(f) for f in filas if f[1]]
    return f' data-resumen="{E(json.dumps(datos, ensure_ascii=False), quote=True)}"' if datos else ""


def diff(texto: str) -> str:
    """Diff unificado coloreado, con números de línea del fichero nuevo."""
    if not texto.strip():
        return '<p class="muted">Sin cambios en ficheros (solo comandos).</p>'
    filas = []
    for l in texto.splitlines():
        if l.startswith(("diff --git", "index ", "new file", "deleted file")):
            continue
        if l.startswith("+++ "):
            nombre = re.sub(r"^\+\+\+ (b/)?", "", l)
            filas.append(f'<div class="d-f">{icono("fichero", 14)}{E(nombre)}</div>')
            continue
        if l.startswith("--- "):
            continue
        clase = "d-a" if l.startswith("+") else "d-b" if l.startswith("-") else "d-h" if l.startswith("@@") else "d-c"
        filas.append(f'<div class="{clase}">{E(l) or "&nbsp;"}</div>')
    return f'<div class="diff">{"".join(filas)}</div>'


# ------------------------------------------------------------------ página
NAV = [("/", "Vista general", "resumen"), ("/vulnerabilidades", "Vulnerabilidades", "alerta"),
       ("/componentes", "Componentes", "caja"), ("/correcciones", "Correcciones", "llave"),
       ("/mantenimiento", "Mantenimiento", "power"), ("/ajustes", "Ajustes", "ajustes")]
# qué cuenta el número de cada entrada del menú (para lectores de pantalla y al pasar el ratón)
NOTA_BADGE = {"/vulnerabilidades": "críticas", "/correcciones": "esperan tu decisión"}


def _cabeza(titulo: str, refrescar: int = 0) -> str:
    meta = f'<noscript><meta http-equiv="refresh" content="{refrescar}"></noscript>' if refrescar else ""
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}
<script>try{{var t=localStorage.getItem("pw-tema");if(t)document.documentElement.dataset.theme=t}}catch(e){{}}</script>
<title>{E(titulo)} - Patchwarden</title><link rel="icon" href="{FAVICON}"><style>{CSS}</style></head>"""


def boton_tema() -> str:
    return (f'<button type="button" class="tema" id="tema" aria-label="Cambiar entre tema claro y oscuro">'
            f'<span class="t-luna">{icono("luna", 16)}<span>Tema oscuro</span></span>'
            f'<span class="t-sol">{icono("sol", 16)}<span>Tema claro</span></span></button>')


def pagina(titulo: str, cuerpo: str, *, activo: str = "/", web: str = "", subtitulo: str = "",
           acciones: str = "", aviso: str = "", toast: str = "", badges: dict | None = None,
           extra_nav: list | None = None, refrescar: int = 0, dialogo_token: bool = False,
           selector: str = "", usuario: str = "", migas: list | None = None, ocupado: str = "", h1: str = "") -> str:
    """h1 = titular de la página si no es el título; migas = [(texto, href)] de las páginas de las que cuelga esta; ocupado = texto si hay un análisis en marcha."""
    badges = badges or {}
    nav = []
    for href, nombre, _ in NAV + (extra_nav or []):
        nota = NOTA_BADGE.get(href, "")
        b = (f'<span class="nb" title="{badges[href]} {nota}">{badges[href]}<span class="sr"> {nota}</span></span>'
             if badges.get(href) else "")
        act = ' class="act" aria-current="page"' if href == activo or (href != "/" and activo.startswith(href + "/")) else ""
        nav.append(f'<a{act} href="{href}"><span>{E(nombre)}</span>{b}</a>')
    t = (f'<div class="toast" role="status">{icono("info", 18)}<span>{E(toast)}</span>'
         f'<button class="toast-x" aria-label="Cerrar">{icono("x", 16)}</button></div>') if toast else ""
    token = ('<label class="campo"><span>Token del panel</span><input type="password" id="dlg-token" '
             'autocomplete="current-password" placeholder="VIGILANTE_PANEL_TOKEN"></label>') if dialogo_token else ""
    ruta = ('<nav class="migas" aria-label="Ruta">' + "".join(
        f'<a href="{E(h, quote=True)}">{E(x)}</a><span aria-hidden="true">/</span>' for x, h in migas) + "</nav>") if migas else ""
    prog = f'<div class="progreso" role="progressbar" aria-label="{E(ocupado, quote=True)}"><i></i></div>' if ocupado else ""
    auto = f' data-refrescar="{refrescar}"' if refrescar else ""
    return f"""{_cabeza(titulo, refrescar)}
<body{auto}>{prog}<a class="salto" href="#contenido">Ir al contenido</a><div class="app">
<header class="cab" id="side"><div class="cab-c"><a class="marca" href="/">{LOGO_SVG.format(t=28)}<span><b>Patchwarden</b><small>{E(web)}</small></span></a>
<button type="button" class="menu" id="menu" aria-expanded="false" aria-controls="nav">{icono("menu", 18)}<span>Menú</span></button>
<nav id="nav" aria-label="Principal">{''.join(nav)}</nav>
<div class="cab-x">{boton_tema()}{pie_usuario(usuario)}</div></div></header>
{aviso}<div class="top{" top-grande" if h1 else ""}"><div class="top-t">{ruta}<h1>{E(h1 or titulo)}</h1>{f'<div class="top-s">{subtitulo}</div>' if subtitulo else ''}</div>
<div class="top-x">{selector}{acciones}</div></div>
<main class="cont" id="contenido">{cuerpo}</main>
<footer class="pie">Nada se aplica sin tu aprobación. Fuentes: NVD, OSV.dev, CISA KEV, EPSS y endoflife.date.</footer></div>
{t}
<dialog id="dlg" aria-labelledby="dlg-t" aria-describedby="dlg-m"><form method="dialog" class="dlg-c">
<h2 id="dlg-t">¿Confirmas?</h2><p id="dlg-m"></p><dl id="dlg-r" class="dl dlg-r" hidden></dl>{DLG_CLAUDE}{token}
<div class="dlg-b"><button class="btn btn-secundario" value="no">Cancelar</button>
<button class="btn btn-primario" value="si" id="dlg-ok">Confirmar</button></div></form></dialog>
<script>{JS}</script></body></html>"""


def pie_usuario(usuario: str) -> str:
    if not usuario:
        return ""
    return (f'<div class="side-user"><span class="side-u" title="{E(usuario, quote=True)}">{E(usuario)}</span>'
            f'<form method="post" action="/salir"><button class="salir" aria-label="Cerrar sesión" title="Cerrar sesión">'
            f'{icono("salir", 16)}</button></form></div>')


def pagina_acceso(titulo: str, cuerpo: str, error: str = "", nota: str = "") -> str:
    """Página sin menú (entrar / crear la cuenta / acceso bloqueado)."""
    err = (f'<div class="banner banner-mal" role="alert">{icono("alerta", 18)}<div><p>{E(error)}</p></div></div>'
           if error else "")
    return f"""{_cabeza(titulo)}
<body><main class="acceso"><div class="acceso-c">
<div class="acceso-m">{LOGO_SVG.format(t=36)}<b>Patchwarden</b></div>
<h1>{E(titulo)}</h1>{f'<p class="muted">{E(nota)}</p>' if nota else ''}{err}{cuerpo}</div></main></body></html>"""


DLG_CLAUDE = ('<div id="dlg-claude" class="dlg-claude" hidden><div class="dlg-sel">'
              '<label class="campo"><span>Modelo</span><select id="dlg-modelo">'
              + "".join(f'<option value="{m[0]}">{m[1]}</option>' for m in consumo.MODELOS)
              + '</select></label><label class="campo"><span>Razonamiento</span><select id="dlg-esfuerzo">'
              + "".join(f'<option value="{e[0]}">{e[1]}</option>' for e in consumo.ESFUERZOS)
              + '</select></label></div><div id="dlg-est" class="dlg-est" aria-live="polite"></div></div>')


def barra_uso(nombre: str, antes, despues, nota: str = "") -> str:
    """Barra de una ventana del plan: lo que había (sólido) y lo que gastó (rayado). Valores 0..1."""
    if despues is None:
        return (f'<div class="uso"><div class="uso-t"><b>{E(nombre)}</b><span>sin medir</span></div>'
                f'{f"<p class=uso-n>{E(nota)}</p>" if nota else ""}</div>')
    antes = despues if antes is None else min(antes, despues)
    txt = (f"{consumo.pct(antes)} → {consumo.pct(despues)} (+{consumo.pct(despues - antes)})"
           if antes != despues else f"{consumo.pct(despues)}")
    alto = " alto" if despues >= 0.9 else ""
    return (f'<div class="uso"><div class="uso-t"><b>{E(nombre)}</b><span>{E(txt)}</span></div>'
            f'<div class="uso-bar{alto}" role="img" aria-label="{E(nombre)}: {E(txt)}">'
            f'<i class="est" style="width:{despues * 100:.1f}%"></i><i style="width:{antes * 100:.1f}%"></i></div>'
            f'{f"<p class=uso-n>{E(nota)}</p>" if nota else ""}</div>')


# Logo de Patchwarden (el mismo que assets/logo.svg): escudo con una tirita
LOGO_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="{t}" height="{t}" class="logo" aria-hidden="true">'
            '<defs><linearGradient id="pw-g" x1="12" y1="6" x2="52" y2="58" gradientUnits="userSpaceOnUse">'
            '<stop offset="0" stop-color="#6d6af8"/><stop offset="1" stop-color="#3b2fc9"/></linearGradient></defs>'
            '<path d="M32 4.5 53 12.2v17.6c0 13.4-8.8 24-21 29.7C19.8 53.8 11 43.2 11 29.8V12.2Z" fill="url(#pw-g)" '
            'stroke="url(#pw-g)" stroke-width="3" stroke-linejoin="round"/><g transform="rotate(-45 32 31.5)">'
            '<rect x="15" y="24.5" width="34" height="14" rx="7" fill="#fff"/>'
            '<rect x="25.5" y="24.5" width="13" height="14" fill="#dcdcff"/><g fill="#4a42dd">'
            '<circle cx="29" cy="28.5" r="1.25"/><circle cx="35" cy="28.5" r="1.25"/>'
            '<circle cx="29" cy="34.5" r="1.25"/><circle cx="35" cy="34.5" r="1.25"/></g></g></svg>')
FAVICON = "data:image/svg+xml," + urllib.parse.quote(LOGO_SVG.format(t=64))


CLARO = """--bg:#fff;--card:#fff;--side:#f7f7f8;--sup:#f4f4f6;--line:#dfdfe5;--line2:#ececf0;--borde:#8b8b96;
--ink:#18181b;--ink2:#43434b;--muted:#62626c;
--pri:#1d1d21;--pri-h:#3a3a42;--on-pri:#fff;
--acc:#4a3fd0;--acc2:#efeefc;
--crit:#cc2a20;--alta:#dc6408;--media:#d6a100;--baja:#2b6cd4;--ok:#1c8746;
--crit-t:#a81c14;--alta-t:#8f3f08;--media-t:#6a5000;--baja-t:#1f55ad;--ok-t:#146634;
--crit-bg:#fdeceb;--alta-bg:#fde3cd;--media-bg:#faedbd;--baja-bg:#e9f1fc;--ok-bg:#dcf0e3;
--crit-l:#f2c6c3;--alta-l:#f1d0b3;--media-l:#e8d793;--ok-l:#bfe0cb;
--rojo:#b8221a;--rojo-h:#971a13;--ok-solid:#17703a;--ok-solid-h:#115a2e;--on-solid:#fff;
--tip-bg:#1d1d21;--tip-ink:#fff;--overlay:rgba(24,24,27,.4);
--tg-bg:#e6e8ec;--tg-h:#2c3a4a;--tg-m:#fff;--tg-ink:#18181b;--tg-k:#556475;--tg-sub:#62626c;--tg-marco:#1d1d21;
--sans:system-ui,-apple-system,"Segoe UI Variable Text","Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"DejaVu Sans Mono",monospace;
--sombra:0 16px 48px rgba(24,24,27,.18);color-scheme:light"""

OSCURO = """--bg:#17181b;--card:#17181b;--side:#121316;--sup:#202126;--line:#33353c;--line2:#26282d;--borde:#747783;
--ink:#ececef;--ink2:#c3c4cb;--muted:#9a9ca7;
--pri:#ececef;--pri-h:#fff;--on-pri:#17181b;
--acc:#aaa4ff;--acc2:#2a2946;
--crit:#ef5a4f;--alta:#ee8434;--media:#d9ae2b;--baja:#5a97f2;--ok:#3fb56c;
--crit-t:#ff9d95;--alta-t:#ffc095;--media-t:#f0d06a;--baja-t:#a5c8ff;--ok-t:#7ddb9f;
--crit-bg:#3a1c1a;--alta-bg:#472b10;--media-bg:#3a3209;--baja-bg:#182843;--ok-bg:#14301e;
--crit-l:#6a302c;--alta-l:#64411e;--media-l:#574a14;--ok-l:#24553a;
--rojo:#c5352b;--rojo-h:#b52d24;--ok-solid:#1e7a43;--ok-solid-h:#1a6e3c;--on-solid:#fff;
--tip-bg:#ececef;--tip-ink:#17181b;--overlay:rgba(0,0,0,.6);
--tg-bg:#202126;--tg-h:#2a323c;--tg-m:#2d2f36;--tg-ink:#ececef;--tg-k:#465361;--tg-sub:#a3a5b0;--tg-marco:#33353c;
--sombra:0 16px 48px rgba(0,0,0,.5);color-scheme:dark"""

CSS = (":root{" + CLARO + "}\n@media (prefers-color-scheme:dark){:root:not([data-theme=light]){" + OSCURO + "}}\n"
       ":root[data-theme=dark]{" + OSCURO + "}\n") + r"""
/* --- base --- */
*{box-sizing:border-box}html,body{margin:0}[hidden]{display:none!important}
body{font:14px/1.5 var(--sans);background:var(--bg);color:var(--ink);-webkit-font-smoothing:antialiased}
h1,h2,h3,h4{font-weight:600;line-height:1.3;margin:0}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline;text-underline-offset:3px}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px;border-radius:4px}
code,.mono{font-family:var(--mono);font-size:.93em}.mono .sans{font-family:var(--sans)}
.muted{color:var(--muted)}.peq{font-size:13px}.num{font-variant-numeric:tabular-nums;text-align:right}
.ico{flex:none;vertical-align:middle}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.salto{position:absolute;left:-999px}.salto:focus{left:16px;top:16px;z-index:70;background:var(--bg);padding:8px 16px}
@keyframes gira{to{transform:rotate(360deg)}}.gira{animation:gira 1.2s linear infinite}

/* --- armazón: cabecera con el menú arriba --- */
.app{display:flex;flex-direction:column;min-height:100vh}
.cab{border-bottom:1px solid var(--line)}
.cab-c,.top,.cont,.pie{width:100%;max-width:1328px;margin:0 auto;padding-left:24px;padding-right:24px}
.cab-c{display:flex;align-items:center;gap:32px;min-height:56px}
.marca{display:flex;gap:12px;align-items:center;color:var(--ink);text-decoration:none!important;min-width:0}
.marca .logo{flex:none}.marca b{display:block;font-size:15px;font-weight:600;line-height:20px}
.marca small{display:block;color:var(--muted);font-size:12px;line-height:16px;max-width:136px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.menu{display:none}
.cab nav{display:flex;gap:24px;flex:1;min-width:0}
.cab nav a{display:flex;align-items:center;gap:8px;min-height:56px;color:var(--ink2);text-decoration:none;white-space:nowrap}
.cab nav a:hover{color:var(--ink)}.cab nav a.act{color:var(--ink);font-weight:600;box-shadow:inset 0 -2px var(--ink)}
.nb{font-size:13px;font-weight:600;font-variant-numeric:tabular-nums;color:var(--acc);line-height:21px;position:relative;top:1px}
.cab-x{display:flex;align-items:center;gap:16px}
.tema{display:flex;align-items:center;min-height:36px;padding:0;border:0;background:transparent;color:var(--ink2);font:inherit;cursor:pointer;white-space:nowrap}
.tema:hover{color:var(--ink)}.tema>span{display:flex;align-items:center;gap:8px}
.t-sol{display:none!important}:root[data-theme=dark] .t-luna{display:none!important}:root[data-theme=dark] .t-sol{display:flex!important}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]) .t-luna{display:none!important}:root:not([data-theme=light]) .t-sol{display:flex!important}}
.side-user{display:flex;align-items:center;gap:4px;color:var(--ink2);padding-left:16px;border-left:1px solid var(--line)}
.side-u{max-width:96px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.side-user form{margin:0}
.salir{all:unset;cursor:pointer;display:grid;place-items:center;width:32px;height:32px;border-radius:6px;color:var(--muted)}
.salir:hover{background:var(--sup);color:var(--ink)}.salir:focus-visible{outline:2px solid var(--acc)}
.pie{margin-top:auto;padding-top:24px;padding-bottom:24px;color:var(--muted);font-size:13px}
.aviso-demo{background:var(--sup);color:var(--ink2);border-bottom:1px solid var(--line2);padding:8px 24px;font-size:13px;text-align:center}
.aviso-demo b{color:var(--ink);margin-right:8px}
.progreso{position:fixed;inset:0 0 auto;height:2px;z-index:60;overflow:hidden;background:var(--acc2)}
.progreso i{position:absolute;inset:0 auto 0 0;width:30%;background:var(--acc);animation:avanza 1.6s ease-in-out infinite}
@keyframes avanza{from{left:-30%}to{left:100%}}
.top{display:flex;justify-content:space-between;align-items:flex-end;gap:16px 32px;padding-top:32px}
.top-t{min-width:0;flex:1}.top h1{font-size:32px;line-height:40px;letter-spacing:-.03em;overflow-wrap:anywhere}
.top-grande{padding-top:40px}.top-grande h1{font-size:44px;line-height:48px;max-width:21ch;text-wrap:balance;overflow-wrap:normal}.top-grande .top-s{margin-top:16px;font-size:16px;color:var(--ink2)}
.top-s{margin-top:4px;color:var(--muted);display:flex;gap:4px 16px;align-items:center;flex-wrap:wrap}
.top-x{display:flex;gap:8px;align-items:center;flex:none}.top-x form{margin:0}
.migas{display:flex;gap:8px;font-size:13px;color:var(--muted);margin-bottom:4px}.migas a{color:var(--muted)}.migas a:hover{color:var(--ink)}
.cont{padding-top:32px;padding-bottom:64px;display:flex;flex-direction:column;gap:40px}

/* --- secciones --- */
.card{min-width:0}
.card-h{display:flex;justify-content:space-between;align-items:center;gap:8px 16px;margin-bottom:12px;flex-wrap:wrap;min-height:32px}
.card-h h2{font-size:20px;line-height:28px;letter-spacing:-.01em}.card-x{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.grid{display:grid;gap:40px 48px}.g2{grid-template-columns:minmax(0,1.7fr) minmax(0,1fr)}.g2b{grid-template-columns:minmax(0,1fr) 360px}
.col{display:flex;flex-direction:column;gap:32px;min-width:0}

/* --- vista general: mapa de webs y cola de actualizaciones --- */
.conmuta{display:flex;border:1px solid var(--borde);border-radius:6px;overflow:hidden}
.conmuta button{font:inherit;min-height:32px;padding:4px 16px;border:0;background:var(--bg);color:var(--ink2);cursor:pointer}
.conmuta button[aria-pressed=true]{background:var(--pri);color:var(--on-pri);font-weight:600}.conmuta button:focus-visible{outline-offset:-4px}
.mapa{display:flex;flex-wrap:wrap;gap:24px 16px}
.mw{min-width:0;display:flex;flex-direction:column;gap:8px;flex:1 1 144px}.mw-3{flex:3 1 256px}.mw-6{flex:5 1 432px}
.mw-h{font:inherit;color:inherit;background:none;border:0;border-bottom:2px solid var(--line);padding:0 0 8px;min-height:44px;cursor:pointer;text-align:left;
display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:0 12px}
.mw-h b{font-size:16px;font-weight:600;overflow-wrap:anywhere}.mw-h span{font-size:13px;color:var(--muted)}
.mw-h:hover{border-color:var(--borde)}.mw-h[aria-pressed=true]{border-color:var(--ink)}
.mw-b{display:flex;flex-wrap:wrap;gap:4px;flex:1;min-height:208px}.mapa>.mw:only-child .mw-b{min-height:96px}.mapa.elige .mw:not(.on) .mw-b{opacity:.35}
.bl{flex:1 1 80px;min-width:0;min-height:64px;padding:8px 12px;border-radius:4px;display:flex;flex-direction:column;justify-content:space-between;gap:8px;overflow:hidden;
text-decoration:none!important}.bl b{font-weight:600;line-height:18px;overflow-wrap:anywhere}.bl span{font-size:13px}
.bl-m{flex:2 1 104px}.bl-g{flex:3 1 144px}.bl:hover{box-shadow:inset 0 0 0 2px currentColor}
.bl-CRITICA{background:var(--rojo);color:var(--on-solid)}.bl-ALTA{background:var(--alta-bg);color:var(--alta-t)}.bl-MEDIA{background:var(--media-bg);color:var(--media-t)}
.bl-BAJA{background:var(--baja-bg);color:var(--baja-t)}.bl-DESCONOCIDA{background:var(--sup);color:var(--ink2)}.bl-ok{background:var(--ok-bg);color:var(--ok-t);flex:1 1 120px}
.mapa-l{display:flex;flex-wrap:wrap;gap:4px 24px;margin-top:16px;align-items:center;color:var(--ink2)}
.mapa-l .sev{color:var(--ink2);font-weight:400;font-size:14px;min-height:24px}.mapa-l b{color:var(--ink);font-weight:600;font-variant-numeric:tabular-nums}
.mapa-l .sev-ok i{background:var(--ok);border-radius:3px}
.cola{display:flex;flex-direction:column;gap:40px}.solo{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center}
.urgentes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,440px),1fr));gap:16px}
.urg{border:1px solid var(--line);border-radius:8px;padding:24px;display:flex;flex-direction:column;gap:16px}
.urg-h{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:4px 16px}.urg h3{font-size:20px;line-height:28px;overflow-wrap:anywhere}
.urg h3 .version{font-size:16px;font-weight:400;margin-left:4px}.urg p{margin:0;color:var(--ink2)}.urg p b{color:var(--crit-t);font-weight:600}
.urg-f{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;margin-top:auto}.urg-f form{margin:0}
.cuentas{display:inline-flex;gap:16px}.cuentas .sev{font-size:14px;font-variant-numeric:tabular-nums}
.t-cola td.accion{text-align:right}.t-cola td.accion form{display:inline-block}
.corta tr[data-extra]{display:none!important}
.col-corr{white-space:nowrap;font-variant-numeric:tabular-nums}
.sops{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,288px),1fr));gap:0 32px}.sops .callout{border-bottom:1px solid var(--line2)!important}
/* --- detalle de una web: componentes a la izquierda, su ficha a la derecha --- */
.dos{display:grid;grid-template-columns:288px minmax(0,1fr);gap:32px 48px;align-items:start;border-top:1px solid var(--line);padding-top:24px}
.lc{display:flex;flex-direction:column;gap:4px;margin-left:-16px}.lc h2{font-size:16px;padding:0 16px;margin-bottom:8px}
.co{font:inherit;color:inherit;background:none;border:0;border-radius:8px;text-align:left;cursor:pointer;display:grid;grid-template-columns:10px minmax(0,1fr) auto;gap:0 12px;
align-items:center;min-height:56px;padding:8px 16px}.co:hover{background:var(--side)}.co[aria-pressed=true]{background:var(--sup);box-shadow:inset 0 0 0 1px var(--line)}
.co i{width:10px;height:10px}.co b{font-weight:600;display:block;overflow-wrap:anywhere}.co small{font-size:13px;color:var(--muted);display:block}.co>span:last-child{font-weight:600;font-variant-numeric:tabular-nums}
.lc details{margin:8px 16px 0}.lc li{display:flex;justify-content:space-between;gap:12px;padding:4px 0}.lc details ul{list-style:none;padding:0}
.fc{display:flex;flex-direction:column;gap:24px;margin-bottom:32px}.fc-h{display:flex;flex-wrap:wrap;gap:16px 32px;justify-content:space-between;align-items:flex-end}
.fc h2{font-size:24px;line-height:32px;letter-spacing:-.02em;overflow-wrap:anywhere}.fc-x{display:flex;flex-direction:column;gap:4px;align-items:flex-end}.fc-x form{margin:0}
.fc .version,.fc-v{font-family:var(--mono);font-size:28px;line-height:40px;letter-spacing:-.02em;gap:8px;white-space:normal;flex-wrap:wrap}.fc .version .ico{width:20px;height:20px}
.fc-t{display:flex;flex-wrap:wrap;justify-content:space-between;gap:4px 16px;margin-bottom:8px}.fc-t b{font-weight:600}
.barra{display:flex;gap:2px;height:24px;border-radius:4px;overflow:hidden}.barra span{min-width:4px;flex:1 1 0}
.barra-l{list-style:none;margin:12px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:4px 24px}.barra-l .sev{font-weight:400;font-size:14px}
.sin-comp .col-comp{display:none}

/* --- botones --- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;font:inherit;font-weight:600;min-height:40px;
padding:4px 16px;border-radius:6px;border:1px solid transparent;cursor:pointer;text-decoration:none!important;white-space:nowrap}
.btn-primario{background:var(--pri);color:var(--on-pri)}.btn-primario:hover{background:var(--pri-h)}
.btn-secundario{background:var(--bg);color:var(--ink);border-color:var(--line)}.btn-secundario:hover{background:var(--sup);border-color:var(--borde)}
.btn-ok{background:var(--ok-solid);color:var(--on-solid)}.btn-ok:hover{background:var(--ok-solid-h)}
.btn-peligro{background:var(--bg);color:var(--crit-t);border-color:var(--crit-l)}.btn-peligro:hover{background:var(--crit-bg)}
.btn-rojo{background:var(--rojo);color:var(--on-solid)}.btn-rojo:hover{background:var(--rojo-h)}
.btn-sm{min-height:32px;padding:4px 12px;font-size:13px}
.btn-fila{min-height:32px;padding:4px 8px;margin:-4px -8px;font-size:13px;background:transparent;color:var(--ink2)}
.btn-fila .ico{color:var(--acc)}.btn-fila:hover{background:var(--acc2);color:var(--ink)}
.btn:disabled{opacity:.6;cursor:default}.btn[aria-busy]{pointer-events:none;opacity:.7}
.btn[aria-busy] .ico{display:none}.btn[aria-busy]::before{content:"";width:16px;height:16px;border-radius:50%;
border:2px solid currentColor;border-right-color:transparent;animation:gira .8s linear infinite}

/* --- gravedad y estado --- */
.sev{display:inline-flex;align-items:center;gap:8px;font-weight:600;font-size:13px;white-space:nowrap;color:var(--ink)}
.sev i,.cnt i{width:10px;height:10px;display:inline-block;flex:none;background:var(--borde)}
.sev-CRITICA i,.cnt-CRITICA i{background:var(--crit);transform:rotate(45deg) scale(.85);border-radius:1px}
.sev-ALTA i,.cnt-ALTA i{background:var(--alta);clip-path:polygon(50% 0,100% 100%,0 100%)}
.sev-MEDIA i,.cnt-MEDIA i{background:var(--media);border-radius:1px;transform:scale(.9)}
.sev-BAJA i,.cnt-BAJA i{background:var(--baja);border-radius:50%}
.cnt{display:inline-flex;align-items:center;justify-content:center;gap:4px;font-weight:600;font-variant-numeric:tabular-nums;
min-width:56px;height:28px;padding:0 8px;border-radius:4px}
.cnt i{width:8px;height:8px}.cnt-0{color:var(--muted);font-weight:400}
.cnt-CRITICA{color:var(--crit-t);background:var(--crit-bg)}.cnt-ALTA{color:var(--alta-t);background:var(--alta-bg)}
.cnt-MEDIA{color:var(--media-t);background:var(--media-bg)}.cnt-BAJA{color:var(--baja-t);background:var(--baja-bg)}
.cnts{display:flex;gap:4px}.cnts .cnt{min-width:44px;padding:0 4px}
.pill{display:inline-flex;align-items:center;gap:4px;font-size:13px;font-weight:600;line-height:24px;white-space:nowrap;color:var(--ink2)}
.pill-ok{color:var(--ok-t)}.pill-mal{color:var(--crit-t)}.pill-aviso{color:var(--alta-t)}.pill-info{color:var(--acc)}
.tag{display:inline-block;font:600 12px/20px var(--sans);border-radius:4px;padding:0 8px;margin-left:8px;background:var(--sup);color:var(--ink2)}
.tag-kev{background:var(--crit-bg);color:var(--crit-t)}
.version{display:inline-flex;align-items:center;gap:4px;font-family:var(--mono);font-size:13px;white-space:nowrap}
.version .de{color:var(--ink2)}.version .ico{color:var(--muted)}.version .a,.fix{color:var(--ok-t);font-weight:600}

/* --- tablas --- */
.tabla{position:relative;overflow-x:auto;margin:0 -12px}
table{border-collapse:separate;border-spacing:0;width:100%;font-size:13.5px}
th{text-align:left;font-size:13px;font-weight:400;color:var(--muted);padding:8px 12px;border-bottom:1px solid var(--line);
white-space:nowrap;background:var(--bg);vertical-align:bottom}
td{padding:12px;border-bottom:1px solid var(--line2);vertical-align:top;line-height:20px}
tbody tr:last-child td{border-bottom:0}tbody tr:hover td{background:var(--side)}tr[data-href]{cursor:pointer}
td b{font-weight:600}td.mono,td span.mono{white-space:nowrap}
.apila td{vertical-align:middle}#t-vulns td,#t-comps td{vertical-align:top}
th .ord{all:unset;cursor:pointer;display:inline-flex;vertical-align:bottom;align-items:center;gap:4px}th .ord:hover{color:var(--ink)}
th .ord:focus-visible{outline:2px solid var(--acc);outline-offset:2px;border-radius:2px}
.o-no{opacity:.45}.o-si{display:none}th[aria-sort=ascending] .ord,th[aria-sort=descending] .ord{color:var(--ink);font-weight:600}
th[aria-sort=ascending] .o-no,th[aria-sort=descending] .o-no{display:none}
th[aria-sort=ascending] .o-si,th[aria-sort=descending] .o-si{display:inline;color:var(--acc)}th[aria-sort=descending] .o-si{transform:rotate(180deg)}
th.num .ord{flex-direction:row-reverse}
.web-n{display:flex;flex-direction:column;min-width:0}.web-n b a,td b a{color:var(--ink)}
.web-n .url{display:inline-block;color:var(--muted);font-size:13px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
td.sevc{padding-left:4px;padding-right:4px;width:72px}th.sevc{padding-left:4px;padding-right:16px}
.td-cve{min-width:280px;width:36%}.td-cve .clamp{margin-top:4px}.td-cve .mono,.td-cve .tag{margin:0 8px 0 0}.td-cve .orig{display:inline-block}td.accion{white-space:nowrap}td.accion form{margin:0}
.clamp{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;max-width:560px}
td .ruta{max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.meter{display:flex;align-items:center;gap:8px;justify-content:flex-end}.meter b{font-weight:400}
.meter span{width:40px;height:4px;border-radius:2px;background:var(--line)}.meter span i{display:block;height:100%;border-radius:2px;background:var(--ink2)}
.mas{display:flex;justify-content:center;padding:16px 0 0}
.filtros{display:flex;gap:8px 16px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.buscar{display:flex;align-items:center;gap:8px;border:1px solid var(--borde);border-radius:6px;padding:0 12px;flex:0 1 304px;color:var(--muted)}
.buscar:focus-within{outline:2px solid var(--acc);outline-offset:1px}
.buscar input{border:0;outline:0;font:inherit;height:34px;padding:0;background:transparent;color:var(--ink);width:100%;min-width:0}
::placeholder{color:var(--muted);opacity:1}
.chips-f{display:flex;gap:4px;flex-wrap:wrap}
.chip{font:inherit;font-size:13px;min-height:32px;padding:4px 12px;border-radius:6px;border:1px solid transparent;background:transparent;color:var(--ink2);
cursor:pointer;display:inline-flex;gap:8px;align-items:center}.chip .ico{color:var(--muted)}.chip .sev{font-weight:400;color:inherit}
.chip:hover{background:var(--sup)}.chip.on{background:var(--acc2);border-color:var(--acc);color:var(--ink);font-weight:600}
.chip.on .ico{color:var(--acc)}.chip.on .sev{font-weight:600}
.contador{margin-left:auto;color:var(--muted);font-size:13px}.orden-movil{display:none}

.seg-CRITICA{background:var(--crit)}.seg-ALTA{background:var(--alta)}.seg-MEDIA{background:var(--media)}.seg-BAJA{background:var(--baja)}

/* --- avisos y estados --- */
.banner{display:flex;gap:16px;align-items:center;padding:16px;border-radius:8px;border:1px solid var(--line);background:var(--side)}
.banner>div{flex:1}.banner b{display:block;font-weight:600}.banner p{margin:0;color:var(--ink2);max-width:88ch}
.banner-info>.ico{color:var(--acc)}.banner-aviso{background:var(--media-bg);border-color:var(--media-l)}.banner-aviso>.ico{color:var(--media-t)}
.banner-mal{background:var(--crit-bg);border-color:var(--crit-l)}.banner-mal>.ico{color:var(--crit-t)}
.banner-ok{background:var(--ok-bg);border-color:var(--ok-l)}.banner-ok>.ico{color:var(--ok-t)}
.callout{display:flex;gap:8px;overflow-wrap:anywhere;padding:8px 0;border-bottom:1px solid var(--line2);font-size:13.5px}
.callout>.ico{color:var(--media-t);margin-top:2px}.callout:last-child{border-bottom:0}.callout>div{min-width:0}
.callout-info{border:0}.callout-info>.ico{color:var(--acc)}
.vacio{color:var(--muted);padding:32px 16px;text-align:center;border:1px dashed var(--line);border-radius:8px}.vacio .ico{color:var(--muted)}
.vacio p{margin:8px auto 0;max-width:64ch;color:var(--ink2)}.vacio-x{margin-top:16px;display:flex;justify-content:center}.vacio-x form{margin:0}
.vacio-x .btn .ico{color:inherit}
.vacio-error{border:1px solid var(--crit-l);background:var(--crit-bg)}.vacio-error>.ico{color:var(--crit-t)}.vacio-error p{color:var(--ink)}
.carga p{display:flex;gap:8px;align-items:center;margin:0 0 8px;color:var(--ink2)}.carga .ico{color:var(--acc)}
.esq-f{display:grid;grid-template-columns:2fr 1.5fr 1fr 1fr;gap:32px;padding:16px 0;border-top:1px solid var(--line2)}
.esq-f i{height:12px;border-radius:4px;background:var(--line2);animation:late 1.6s ease-in-out infinite alternate}@keyframes late{to{opacity:.4}}
.toast{position:fixed;right:24px;bottom:24px;z-index:60;display:flex;gap:12px;align-items:center;background:var(--tip-bg);color:var(--tip-ink);
padding:12px 12px 12px 16px;border-radius:8px;box-shadow:var(--sombra);max-width:min(448px,calc(100vw - 32px));animation:entra .2s ease-out}
.toast-x{background:transparent;border:0;color:inherit;cursor:pointer;padding:4px;display:grid}@keyframes entra{from{transform:translateY(8px);opacity:0}}

/* --- listas, datos y estado de la web --- */
.lista{display:flex;flex-direction:column}
.estado-web{display:flex;gap:12px;align-items:flex-start}.ew-i{display:grid;place-items:center;width:24px;height:24px;flex:none}
.ew-on{color:var(--ok-t)}.ew-off{color:var(--crit-t)}.estado-web b{font-weight:600;font-size:16px;line-height:24px;display:block}.estado-web span{display:block}
.fila-estado{display:flex;justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap;padding:16px 0;border-block:1px solid var(--line)}.fila-estado form{margin:0}
.dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px 16px;margin:0}.dl dt{color:var(--muted)}.dl dd{margin:0;overflow-wrap:anywhere}
.uso{margin-top:16px}.uso:first-child{margin-top:0}.uso-t{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap}
.uso-t b{font-weight:600}.uso-t span{font-variant-numeric:tabular-nums;color:var(--ink2)}
.uso-bar{position:relative;height:8px;border-radius:4px;background:var(--line2);overflow:hidden;margin-top:4px}
.uso-bar i{position:absolute;inset:0 auto 0 0;background:var(--acc)}
.uso-bar i.est{background:repeating-linear-gradient(135deg,var(--acc) 0 3px,var(--acc2) 3px 6px)}
.uso-bar.alto i{background:var(--alta)}.uso-bar.alto i.est{background:repeating-linear-gradient(135deg,var(--alta) 0 3px,var(--alta-bg) 3px 6px)}
.uso-n{margin:4px 0 0;font-size:13px;color:var(--muted)}

/* --- detalle de un plan --- */
.pasos-plan{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;list-style:none;margin:0;padding:0}
.paso{border-top:2px solid var(--line);padding-top:8px;display:grid;grid-template-columns:20px 1fr;column-gap:8px;align-items:start;align-content:start}
.paso .ico{color:var(--muted);margin-top:2px}.paso b{font-weight:600;color:var(--ink2)}.paso small{grid-column:2;color:var(--muted);font-size:13px}
.paso.hecho{border-color:var(--ok)}.paso.hecho .ico{color:var(--ok-t)}.paso.actual{border-color:var(--acc)}.paso.actual .ico{color:var(--acc)}
.paso.hecho b,.paso.actual b,.paso.fallo b{color:var(--ink)}.paso.fallo{border-color:var(--crit)}.paso.fallo .ico{color:var(--crit-t)}
.decision{position:sticky;top:16px;z-index:5;display:flex;align-items:center;gap:16px;flex-wrap:wrap;justify-content:space-between;
background:var(--bg);border:1px solid var(--borde);border-radius:8px;padding:12px 16px}
.decision .resumen{display:flex;gap:4px 24px;flex-wrap:wrap;color:var(--ink2)}.decision .resumen b{color:var(--ink)}.decision form{margin:0}
.cambio{border:1px solid var(--line);border-radius:8px}.cambio.aprobado{border-color:var(--ok)}.cambio.rechazado{background:var(--side)}
.cambio-h{padding:16px 24px 0}.cambio-h small{color:var(--muted);font-size:13px}.cambio-h h2{font-size:18px;line-height:24px}
.chips{display:flex;gap:4px 16px;flex-wrap:wrap;margin-top:4px}.cambio .card-b{padding:16px 24px}
.just{display:flex;flex-direction:column;gap:12px}.just>div,.revertir{display:grid;grid-template-columns:152px minmax(0,72ch);gap:16px}
.just h3,.revertir h3{font-size:14px;line-height:21px;font-weight:400;color:var(--muted)}.just p,.revertir p{margin:0}.revertir{margin-top:12px}
.compat{display:grid;grid-template-columns:repeat(3,1fr);gap:16px 24px;margin-top:16px;padding-top:16px;border-top:1px solid var(--line2)}
.compat h3{font-size:14px;margin-bottom:4px}.compat ul{margin:0;padding-left:16px;color:var(--ink2)}.compat p{margin:0}
.cambio-f{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line2);padding:12px 24px}
.cambio-f form{display:flex;gap:8px;margin:0}
.decidido{display:flex;gap:8px;align-items:center;font-weight:600}.decidido.ok{color:var(--ok-t)}.decidido.no{color:var(--ink2)}
details{border-top:1px solid var(--line2);margin-top:12px}
summary{cursor:pointer;padding:8px 0;font-weight:600;list-style:none;display:flex;gap:8px;align-items:center;min-height:36px}
summary::-webkit-details-marker{display:none}summary::before{content:"";width:6px;height:6px;border-right:2px solid var(--muted);
border-bottom:2px solid var(--muted);transform:rotate(-45deg);margin:0 4px;flex:none}
details[open]>summary::before{transform:rotate(45deg)}details>div{padding:0 0 12px}details ul{padding-left:16px;margin:0;overflow-wrap:anywhere}details ul.tl{padding:0}
.diff{font-family:var(--mono);font-size:12.5px;line-height:20px;border:1px solid var(--line);border-radius:6px;overflow:auto;max-height:440px}
.diff div{padding:0 12px;white-space:pre;width:max-content;min-width:100%}.d-a{background:var(--ok-bg);color:var(--ok-t)}.d-b{background:var(--crit-bg);color:var(--crit-t)}
.d-h{color:var(--muted);background:var(--sup)}.d-c{color:var(--ink2)}
.d-f{display:flex;gap:8px;align-items:center;font-weight:600;padding:8px 12px!important;border-block:1px solid var(--line)}.d-f:first-child{border-top:0}
.tl{list-style:none;margin:0;padding:0}.tl li{display:flex;gap:12px;padding:4px 0 12px;position:relative}
.tl li:not(:last-child)::before{content:"";position:absolute;left:9.5px;top:28px;bottom:0;width:1px;background:var(--line)}
.tl-i{width:20px;height:20px;border-radius:50%;display:grid;place-items:center;flex:none;background:var(--sup);color:var(--ink2)}
.tl-ok .tl-i{background:var(--ok-bg);color:var(--ok-t)}.tl-mal .tl-i{background:var(--crit-bg);color:var(--crit-t)}
.tl-c{min-width:0;flex:1}.tl-c b{font-weight:600}.tl-c p{margin:0;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
.tl-c pre{margin:4px 0 0;background:var(--sup);border-radius:6px;padding:8px;font:12px/18px var(--mono);max-height:224px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.tl details{margin:0;border:0}.tl summary{padding:4px 0;min-height:28px;font-size:13px;font-weight:400;color:var(--acc)}.tl details>div{padding:0}

/* --- diálogo de confirmación --- */
dialog{border:1px solid var(--line);border-radius:12px;padding:0;box-shadow:var(--sombra);width:min(544px,calc(100vw - 32px));
max-height:calc(100vh - 32px);overflow:auto;background:var(--bg);color:var(--ink)}
dialog::backdrop{background:var(--overlay)}.dlg-c{padding:24px 24px 0}
.dlg-c h2{font-size:18px;line-height:24px;margin-bottom:8px}.dlg-c>p{margin:0;color:var(--ink2)}
.dlg-r{margin-top:16px;padding:16px;background:var(--side);border:1px solid var(--line2);border-radius:8px;font-size:13.5px}
.dlg-r ul{list-style:none;margin:0;padding:0}.dlg-r li+li{margin-top:4px}
.dlg-b{display:flex;justify-content:flex-end;gap:8px;position:sticky;bottom:0;background:var(--bg);margin:0 -24px;padding:16px 24px 24px}
.dlg-claude{margin-top:16px}.dlg-sel{display:grid;grid-template-columns:1fr 1fr;gap:16px}.dlg-sel .campo{margin:0}
.dlg-est{margin-top:16px;font-size:13.5px;color:var(--ink2)}.dlg-est .dl{margin-top:12px}

/* --- formularios y ajustes --- */
.campo{display:flex;flex-direction:column;gap:4px;margin-top:16px;font-weight:600}
.campo input:not([type=checkbox]),.campo select,.sel select,.orden-movil select{font:inherit;font-weight:400;height:36px;padding:0 12px;border:1px solid var(--borde);
border-radius:6px;background:var(--bg);color:var(--ink);width:100%;min-width:0}
.campo input.mono{font-family:var(--mono)!important;font-size:13px!important}
.campo input:focus,.campo select:focus,.sel select:focus,.orden-movil select:focus{outline:2px solid var(--acc);outline-offset:1px}
.campo input:disabled,.campo select:disabled{background:var(--sup)!important;border-color:var(--line)!important;color:var(--muted)!important;cursor:not-allowed}
.campo .ayuda{font-weight:400;color:var(--muted);font-size:13px}input[type=checkbox]{width:16px;height:16px;margin:2px 0 0;accent-color:var(--acc);flex:none}
.campo-bool{flex-direction:row;align-items:flex-start;gap:12px}.campo-bool span{display:flex;flex-direction:column;gap:4px}.campo-bool .fijado{flex-direction:row}
.secreto{display:flex;gap:16px;align-items:center}.secreto input[type=password]{flex:1}
.secreto label{display:flex;gap:8px;align-items:center;font-weight:400}.secreto input[type=checkbox]{margin:0}
.fijado{display:inline-flex;gap:4px;align-items:center;flex-wrap:wrap;font-weight:400;font-size:13px;color:var(--media-t)}
.sel{display:flex;align-items:center;gap:8px;color:var(--muted)}.sel select{width:224px;height:40px!important;max-width:100%;text-overflow:ellipsis;color:var(--ink)}
.pestanas{display:flex;gap:24px;border-bottom:1px solid var(--line);overflow-x:auto;scrollbar-width:none}
.pestanas a{padding:8px 0;color:var(--ink2);border-bottom:2px solid transparent;white-space:nowrap;text-decoration:none!important}
.pestanas a:hover{color:var(--ink)}.pestanas a[aria-current=page]{color:var(--ink);font-weight:600;border-color:var(--ink)}
.pestanas a:focus-visible{outline-offset:-2px}
.card-form{display:grid;grid-template-columns:232px minmax(0,680px);gap:8px 48px;padding-bottom:40px;border-bottom:1px solid var(--line2)}
.card-form:last-child{border:0;padding:0}.card-form .card-h{align-items:flex-start;margin:0}.card-form .form-pie{justify-content:flex-start}
.ajustes-g{display:flex;flex-direction:column;gap:16px}.ajustes-g .campo{margin:0}
.form-estrecho{max-width:440px}.form-estrecho .campo:first-child{margin-top:0}
.form-pie{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;margin-top:24px}.form-pie form{margin:0}
.card-destacada{border:1px solid var(--acc);border-radius:8px;padding:16px 24px 24px}

/* --- acceso --- */
.acceso{min-height:100vh;display:grid;place-items:center;padding:32px 24px;background:var(--side)}
.acceso-c{width:min(400px,100%);background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:32px}
.acceso-m{display:flex;align-items:center;gap:12px;font-size:16px}.acceso-m b{font-weight:600}
.acceso h1{font-size:24px;line-height:32px;letter-spacing:-.02em;margin-top:32px}.acceso p{margin:4px 0 0}
.acceso .banner{margin-top:16px;padding:12px}.acceso .banner p{margin:0}.acceso .campo input{height:44px}.acceso .btn{width:100%;margin-top:24px;min-height:44px}

/* --- Telegram simulado (demo) --- */
.telefono{max-width:432px;margin:0 auto;border-radius:24px;border:8px solid var(--tg-marco);background:var(--tg-bg);overflow:hidden;
display:flex;flex-direction:column;height:min(78vh,820px)}
.tg-h{background:var(--tg-h);color:var(--on-solid);display:flex;gap:12px;align-items:center;padding:12px 16px}
.tg-av{width:36px;height:36px;border-radius:50%;background:var(--tg-k);display:grid;place-items:center}
.tg-h b{display:block}.tg-h small{font-size:12px}
.tg-chat{flex:1;overflow-y:auto;padding:16px 12px}
.tg-m{background:var(--tg-m);color:var(--tg-ink);border-radius:12px 12px 12px 4px;padding:8px 12px;margin:12px 32px 4px 0;font-size:13.5px;overflow-wrap:anywhere}
.tg-m time{display:block;text-align:right;color:var(--tg-sub);font-size:12px}
.tg-k{display:grid;gap:4px;margin:0 32px 4px 0}.tg-k div{display:flex;gap:4px}.tg-k form{flex:1;display:flex}
.tg-k button{flex:1;font:inherit;font-size:13px;font-weight:600;border:0;border-radius:8px;padding:8px;cursor:pointer;background:var(--tg-k);color:var(--on-solid)}
.tg-k button:hover{background:var(--tg-h)}
.tg-sep{text-align:center;margin:16px 0 4px}.tg-sep span{background:var(--tg-k);color:var(--on-solid);border-radius:12px;padding:4px 12px;font-size:12px}
.tg-pie{background:var(--tg-m);padding:12px 16px;color:var(--tg-sub);font-size:13px;display:flex;gap:8px;align-items:center}

/* --- adaptación --- */
@media (min-width:1320px){.tabla-fija{overflow:visible}.tabla-fija th{position:sticky;top:0;z-index:2}}
@media (max-width:1180px){.top{flex-wrap:wrap}.top-t{flex:1 1 100%}.top-x{flex:0 1 auto;flex-wrap:wrap}.g2,.g2b{grid-template-columns:minmax(0,1fr)}}
@media (max-width:1320px){.cab-c,.cab nav{gap:20px}.marca small,.tema>span>span{display:none}}
@media (max-width:1176px){.marca small{display:block}.tema>span>span{display:inline}.top{flex-wrap:wrap}.top-t{flex:1 1 100%}.top-x{flex:0 1 auto;flex-wrap:wrap}.g2,.g2b{grid-template-columns:minmax(0,1fr)}
.cab-c{flex-wrap:wrap;gap:0 16px;padding-top:8px;padding-bottom:8px}.marca{flex:1}
.menu{display:flex;align-items:center;gap:8px;min-height:40px;padding:0 12px;font:inherit;font-weight:600;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:6px;cursor:pointer}
.cab nav,.cab-x{display:none;flex:1 1 100%}.cab.abierto nav{display:flex;flex-direction:column;gap:0;padding-top:16px}.cab nav a{min-height:44px}
.cab nav a.act{box-shadow:none;color:var(--acc)}.cab.abierto .cab-x{display:flex;justify-content:space-between;border-top:1px solid var(--line);margin-top:8px;padding-top:8px}.side-user{border:0}
}
@media (max-width:860px){
.cab-c,.top,.cont,.pie{padding-left:16px;padding-right:16px}.top{padding-top:24px}.cont{padding-top:24px;gap:32px}.aviso-demo{padding:8px 16px;text-align:left}
.top h1{font-size:28px;line-height:36px}.top-grande h1{font-size:32px;line-height:36px}.dos,.card-form{grid-template-columns:minmax(0,1fr)}.card-form{padding-bottom:32px}.lc{margin-left:0}
.top-x{width:100%}.top-x .sel{flex:1 1 100%}.sel>span{display:none}.sel select{width:100%}.top-x form{flex:1}.top-x form .btn{width:100%}
.compat{grid-template-columns:minmax(0,1fr)}.decision{position:static}.fc-x{width:100%;align-items:stretch}.fc-x form,.fc-x .btn{width:100%}
}
@media (max-width:720px){
/* tablas apiladas: cada fila es una ficha, con la etiqueta de la columna (data-l) */
.tabla{margin:0;overflow:visible}.tabla:has(table:not(.apila)){overflow-x:auto}
.apila,.apila tbody{display:block}.apila thead{display:none}
.apila tr{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;padding:16px 0;border-bottom:1px solid var(--line)}
.apila tr:last-child{border-bottom:0}.apila tr:hover td{background:none}
.apila td{grid-column:1/-1;border:0;padding:0!important;display:grid;grid-template-columns:auto minmax(0,1fr);column-gap:16px;justify-items:end;align-items:center;text-align:right;width:auto!important;min-width:0}
.apila td::before{content:attr(data-l);grid-row:1/span 4;align-self:start;color:var(--muted);font-size:13px;text-align:left}.apila td:not([data-l])::before{display:none}
.apila td.td-n,.apila td.td-cve,.apila td.mitad,.apila td.sevc,.apila td.accion{justify-items:normal}
.apila td.td-n,.apila td.td-cve{display:block;text-align:left;font-size:15px}.apila td.td-cve{font-size:14px}
.apila td.mitad{grid-column:span 2}.apila td.sevc{grid-column:span 1}
.apila td.mitad,.apila td.sevc{display:block;text-align:left}.apila td.mitad::before,.apila td.sevc::before{display:block;margin-bottom:4px}.apila .meter{justify-content:flex-start}
.apila td.sevc .cnt{width:100%}.apila td.accion:empty{display:none}
.apila td.accion{display:block;text-align:left}.apila td.accion .btn{width:100%;margin:0;min-height:40px;border:1px solid var(--line)}
.apila .web-n .url{max-width:100%}.apila td .ruta{max-width:100%}.apila .clamp{max-width:none}.pestanas{flex-wrap:wrap;gap:0 24px;border:0}
.orden-movil{display:flex;align-items:center;gap:12px;color:var(--muted);padding:8px 0}.orden-movil span{white-space:nowrap}
.filtros .buscar{flex:1 1 100%}.filtros .buscar input{height:42px}.contador{margin-left:0;width:100%}.chip{min-height:40px;border-color:var(--line)}
.pasos-plan{grid-template-columns:1fr 1fr;gap:16px 8px}.just>div,.revertir{grid-template-columns:minmax(0,1fr);gap:0}
.cambio-h,.cambio .card-b,.cambio-f{padding-left:16px;padding-right:16px}.cambio-f form{width:100%}.cambio-f form .btn{flex:1;min-height:44px}
.decision form,.decision .btn,.fila-estado form,.fila-estado .btn,.banner>.btn{width:100%}.decision .btn,.top-x .btn{min-height:44px}.banner{flex-wrap:wrap}.banner>div{flex:1 1 200px}
.form-pie .btn,.form-pie form{width:100%}.form-pie .btn{min-height:44px}
.mapa-l a{min-height:32px!important}.conmuta button{min-height:40px}.urg{padding:16px}.urg-f>.btn,.urg-f form,.urg-f form .btn{width:100%}.urg-f .btn{min-height:44px}
.campo input:not([type=checkbox]),.campo select,.sel select,.orden-movil select,.buscar input{font-size:16px;height:44px}
.dlg-r,.dlg-sel{grid-template-columns:minmax(0,1fr)}.dlg-r{gap:4px}.dlg-r dd{margin-bottom:8px}.dlg-b .btn{flex:1;min-height:44px}
.toast{right:16px;bottom:16px}.esq-f{grid-template-columns:2fr 1fr}.esq-f i:nth-child(n+3){display:none}.acceso-c{padding:24px}
}
@media (prefers-reduced-motion:reduce){*,*::before{animation-duration:.01ms!important;animation-iteration-count:1!important}.progreso i{width:100%;left:0}}
"""

JS = r"""
(function(){
  // Aviso flotante
  var t=document.querySelector('.toast');
  if(t){t.querySelector('.toast-x').onclick=function(){t.remove();};setTimeout(function(){t&&t.remove();},9000);
    try{var u=new URL(location.href);u.searchParams.delete('msg');history.replaceState(null,'',u.pathname+u.search+u.hash);}catch(e){}}
  // Confirmaciones: formularios con data-confirmar
  var dlg=document.getElementById('dlg'),pendiente=null;
  document.querySelectorAll('form[data-confirmar]').forEach(function(f){
    f.addEventListener('submit',function(e){
      if(f.dataset.ok){return;}
      e.preventDefault();pendiente=f;
      document.getElementById('dlg-t').textContent=f.dataset.titulo||'¿Confirmas?';
      document.getElementById('dlg-m').textContent=f.dataset.confirmar;
      pintarResumen(f.dataset.resumen);prepararClaude(f);
      var ok=document.getElementById('dlg-ok');ok.className='btn '+(f.dataset.tono||'btn-primario');
      ok.textContent=f.dataset.boton||'Confirmar';
      if(dlg.showModal){dlg.showModal();}else if(confirm(f.dataset.confirmar)){enviar('si');}
    });
  });
  // Resumen de lo que va a pasar: pares etiqueta / texto o lista, siempre como texto plano
  function pintarResumen(json){
    var r=document.getElementById('dlg-r');r.textContent='';r.hidden=!json;if(!json)return;
    JSON.parse(json).forEach(function(f){
      r.appendChild(el('dt',null,f[0]));var dd=el('dd',f[2]||null);
      if(Array.isArray(f[1])){var ul=el('ul');f[1].forEach(function(x){ul.appendChild(el('li',null,x));});dd.appendChild(ul);}
      else dd.textContent=f[1];
      r.appendChild(dd);});
  }
  function ocupar(b){if(b){b.setAttribute('aria-busy','true');}}
  function enviar(v){
    if(v!=='si'||!pendiente)return;ocupar(pendiente.querySelector('.btn'));
    var tk=document.getElementById('dlg-token');
    if(tk&&tk.value){var h=document.createElement('input');h.type='hidden';h.name='token';h.value=tk.value;pendiente.appendChild(h);}
    var c=document.createElement('input');c.type='hidden';c.name='confirmar';c.value='si';pendiente.appendChild(c);
    if(pendiente.dataset.claude){['modelo','esfuerzo'].forEach(function(n){var h=document.createElement('input');
      h.type='hidden';h.name=n;h.value=document.getElementById('dlg-'+n).value;pendiente.appendChild(h);});}
    pendiente.dataset.ok='1';pendiente.submit();
  }
  // Formularios sin diálogo: el botón pulsado queda ocupado y no se envía dos veces
  document.addEventListener('submit',function(e){
    if(e.defaultPrevented||e.target.method==='dialog')return;
    if(e.target.dataset.enviado){e.preventDefault();return;}
    e.target.dataset.enviado='1';ocupar(e.submitter);
  });
  addEventListener('pageshow',function(e){if(e.persisted)document.querySelectorAll('[data-enviado]').forEach(function(f){
    delete f.dataset.enviado;f.querySelectorAll('[aria-busy]').forEach(function(b){b.removeAttribute('aria-busy');});});});
  if(dlg){dlg.addEventListener('close',function(){enviar(dlg.returnValue);});}
  // Corregir con Claude: modelo, razonamiento y consumo estimado (5 h, semanal y equivalente API)
  var dc=document.getElementById('dlg-claude'),selM=document.getElementById('dlg-modelo'),
      selE=document.getElementById('dlg-esfuerzo'),est=document.getElementById('dlg-est'),datosEst=null;
  function pct(x){if(x==null)return '—';var v=x*100;return v>0&&v<1?'<1 %':Math.round(v)+' %';}
  function usd(x){return x<1?x.toFixed(3)+' $':x.toFixed(2)+' $';}
  function el(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e;}
  function filaUso(nombre,lim,p){
    var d=el('div','uso'),t=el('div','uso-t'),b=el('div','uso-bar'),actual=lim?lim.uso:null,delta=p?p.delta:null;
    t.appendChild(el('b',null,nombre));
    var txt=actual==null?'sin medir todavía':'ahora '+pct(actual)+(delta!=null?' → ≈ '+pct(Math.min(1,actual+delta)):'');
    t.appendChild(el('span',null,txt));d.appendChild(t);
    if(actual!=null){
      var fin=Math.min(1,actual+(delta||0));if(fin>=0.9)b.classList.add('alto');
      var i1=el('i','est');i1.style.width=(fin*100)+'%';var i2=el('i');i2.style.width=(actual*100)+'%';
      b.appendChild(i1);b.appendChild(i2);b.setAttribute('role','img');b.setAttribute('aria-label',nombre+': '+txt);d.appendChild(b);
    }
    var nota=[];
    if(delta!=null)nota.push('esta corrección ≈ +'+pct(delta));
    else nota.push('el gasto en % se conocerá tras la primera corrección');
    if(lim&&lim.reinicio)nota.push('se reinicia '+lim.reinicio);
    if(actual!=null&&delta!=null&&actual+delta>=1)nota.unshift('Atención: podría agotarse');
    d.appendChild(el('p','uso-n',nota.join('; ')));return d;
  }
  function pintarEst(){
    if(!datosEst)return;var e=datosEst.estimaciones[selM.value+'|'+selE.value];est.textContent='';
    if(!e||!datosEst.n){est.appendChild(el('p',null,'No hay componentes que corregir.'));return;}
    var lim=datosEst.limites||{};
    est.appendChild(filaUso('Ventana de 5 horas',lim.five_hour,e.plan.five_hour));
    est.appendChild(filaUso('Límite semanal',lim.seven_day,e.plan.seven_day));
    var dl=el('dl','dl');
    dl.appendChild(el('dt',null,'Por API costaría'));
    dl.appendChild(el('dd',null,'≈ '+usd(e.coste_usd)+(datosEst.n>1?' ('+datosEst.n+' componentes)':'')));
    if(e.duracion_s){dl.appendChild(el('dt',null,'Duración típica'));dl.appendChild(el('dd',null,'≈ '+Math.max(1,Math.round(e.duracion_s/60))+' min'+(datosEst.n>1?' por componente':'')));}
    est.appendChild(dl);
    est.appendChild(el('p','uso-n','Estimación: '+e.fuente+'. Hasta el doble si la verificación falla y Claude reintenta. '
      +(datosEst.medido?'Uso del plan medido el '+datosEst.medido+'; ':'')+'incluye lo que uses de Claude fuera del vigilante.'));
  }
  function prepararClaude(f){
    if(!dc)return;dc.hidden=!f.dataset.claude;if(!f.dataset.claude)return;
    datosEst=null;est.textContent='Calculando el consumo estimado…';
    fetch('/api/claude/estimacion?'+f.dataset.claude,{credentials:'same-origin'}).then(function(r){
      if(!r.ok)throw new Error(r.status);return r.json();}).then(function(d){
      datosEst=d;var p=(d.defecto||'').split('|');
      if(!selM.dataset.tocado&&p[0])selM.value=p[0];if(!selE.dataset.tocado&&p[1])selE.value=p[1];pintarEst();
    }).catch(function(){est.textContent='No se pudo calcular la estimación. Puedes continuar igualmente.';});
  }
  if(dc){[selM,selE].forEach(function(s){s.addEventListener('change',function(){s.dataset.tocado='1';pintarEst();});});}
  // Filtros de la tabla de vulnerabilidades
  var tabla=document.getElementById('t-vulns');
  if(tabla){
    var q=document.getElementById('f-q'),chips=document.querySelectorAll('.chip[data-sev]'),kev=document.getElementById('f-kev'),
        cont=document.getElementById('f-n'),filas,activas={};
    var comp='',limite=25,mas=document.getElementById('f-mas'),nada=document.querySelector('[data-vacio-de="#t-vulns"]');
    function aplicar(reset){
      if(reset!==false)limite=25;
      filas=tabla.querySelectorAll('tbody tr');
      var txt=(q.value||'').toLowerCase(),haySev=Object.keys(activas).length>0,n=0,vistas=0,base=0;
      filas.forEach(function(r){
        var suyo=!comp||r.dataset.comp===comp;if(suyo)base++;
        var ok=suyo&&(!txt||r.dataset.texto.indexOf(txt)>=0)&&(!haySev||activas[r.dataset.sev])&&(!kev.classList.contains('on')||r.dataset.kev==='1');
        if(ok)n++;var ver=ok&&n<=limite;r.style.display=ver?'':'none';if(ver)vistas++;
      });
      cont.textContent=n===base?base+(base===1?' vulnerabilidad':' vulnerabilidades'):n+' de '+base+' con estos filtros';
      if(nada){nada.hidden=n>0;tabla.hidden=n===0;}
      if(mas){mas.hidden=vistas>=n;mas.querySelector('span').textContent='Mostrar más ('+(n-vistas)+' restantes)';}
    }
    if(mas){mas.onclick=function(){limite+=50;aplicar(false);};}
    q.addEventListener('input',function(){aplicar();});
    chips.forEach(function(c){c.onclick=function(){c.setAttribute('aria-pressed',c.classList.toggle('on'));
      if(c.classList.contains('on'))activas[c.dataset.sev]=1;else delete activas[c.dataset.sev];aplicar();};});
    kev.onclick=function(){kev.setAttribute('aria-pressed',kev.classList.toggle('on'));aplicar();};
    tabla.addEventListener('ordenada',function(){aplicar(false);});
    var p=new URLSearchParams(location.search);if(p.get('q')){q.value=p.get('q');}
    if(p.get('sev')){var c=document.querySelector('.chip[data-sev="'+p.get('sev')+'"]');if(c)c.click();}
    if(p.get('kev')){kev.click();}
    // Detalle de una web: la lista de componentes elige qué ficha y qué filas se ven
    var lista=document.querySelectorAll('[data-sel-comp]');
    function elegir(c,url){
      comp=c;lista.forEach(function(b){b.setAttribute('aria-pressed',b.dataset.selComp===c);});
      document.querySelectorAll('[data-ficha-comp]').forEach(function(f){f.hidden=f.dataset.fichaComp!==c;});
      tabla.classList.toggle('sin-comp',!!c);aplicar();
      if(url){var u=new URL(location.href);['q','sev','kev'].forEach(function(k){u.searchParams.delete(k);});
        u.searchParams.set('comp',c);history.replaceState(null,'',u);}
    }
    if(lista.length){
      lista.forEach(function(b){b.onclick=function(){elegir(b.dataset.selComp,true);
        if(innerWidth<=860)document.getElementById('ficha').scrollIntoView({block:'start'});};});
      var ini=p.get('comp'),hay=Array.prototype.some.call(lista,function(b){return b.dataset.selComp===ini;});
      elegir(hay?ini:(p.get('q')||p.get('sev')||p.get('kev'))?'':lista[1].dataset.selComp);
    }else aplicar();
  }
  // Tablas ordenables: <th data-tipo="num|texto"> y, si hace falta, data-v en la celda
  function ordenar(th,asc){
    var t=th.closest('table'),cuerpo=t.tBodies[0],i=Array.prototype.indexOf.call(th.parentNode.children,th);
    t.querySelectorAll('th[data-tipo]').forEach(function(x){x.setAttribute('aria-sort','none');});
    th.setAttribute('aria-sort',asc?'ascending':'descending');
    var num=th.dataset.tipo==='num';
    function v(r){var c=r.children[i];if(!c)return '';var d=c.dataset.v!==undefined?c.dataset.v:c.textContent.trim();
      return num?(parseFloat(d)||0):d.toLowerCase();}
    var rs=Array.prototype.slice.call(cuerpo.rows);
    rs.sort(function(a,b){var x=v(a),y=v(b);var c=num?x-y:x.localeCompare(y,'es',{numeric:true});return asc?c:-c;});
    rs.forEach(function(r){cuerpo.appendChild(r);});
    t.dispatchEvent(new Event('ordenada'));
  }
  document.querySelectorAll('table').forEach(function(t){
    var ths=t.querySelectorAll('th[data-tipo]');if(!ths.length)return;
    ths.forEach(function(th){th.querySelector('.ord').addEventListener('click',function(){
      var s=th.getAttribute('aria-sort');ordenar(th,s==='none'?th.dataset.desc===undefined:s!=='ascending');});});
    // En pantallas estrechas la tabla se apila sin cabecera: el orden se elige en un desplegable
    if(!t.classList.contains('apila')||t.tBodies[0].rows.length<2)return;
    var l=el('label','orden-movil'),s=el('select');l.appendChild(el('span',null,'Ordenar por'));
    s.appendChild(el('option',null,'Orden inicial'));s.options[0].disabled=true;
    ths.forEach(function(th){s.appendChild(el('option',null,th.querySelector('.ord').textContent.trim()));});
    s.addEventListener('change',function(){var th=ths[s.selectedIndex-1];if(th)ordenar(th,th.dataset.desc===undefined);});
    l.appendChild(s);t.parentNode.parentNode.insertBefore(l,t.parentNode);
  });
  // Filtros genéricos de tabla: .filtros[data-tabla] con búsqueda y chips data-campo/data-valor
  document.querySelectorAll('.filtros[data-tabla]').forEach(function(f){
    var t=document.querySelector(f.dataset.tabla);if(!t)return;
    var q=f.querySelector('input[type=search]'),n=f.querySelector('.contador'),
        vacio=document.querySelector('[data-vacio-de="'+f.dataset.tabla+'"]'),sel={};
    function aplicar(){
      var txt=(q.value||'').toLowerCase(),rs=t.tBodies[0].rows,k=0;
      Array.prototype.forEach.call(rs,function(r){
        var ok=!txt||(r.dataset.texto||r.textContent.toLowerCase()).indexOf(txt)>=0;
        Object.keys(sel).forEach(function(c){if(ok&&!sel[c][r.dataset[c]])ok=false;});
        r.style.display=ok?'':'none';if(ok)k++;});
      n.textContent=k===rs.length?rs.length+' '+f.dataset.unidad:k+' de '+rs.length+' '+f.dataset.unidad;
      if(vacio){vacio.hidden=k>0;t.hidden=k===0;}
    }
    q.addEventListener('input',aplicar);
    f.querySelectorAll('.chip[data-campo]').forEach(function(c){c.onclick=function(){
      var on=c.classList.toggle('on'),campo=c.dataset.campo;c.setAttribute('aria-pressed',on);
      sel[campo]=sel[campo]||{};if(on)sel[campo][c.dataset.valor]=1;else delete sel[campo][c.dataset.valor];
      if(!Object.keys(sel[campo]).length)delete sel[campo];aplicar();};});
    aplicar();
  });
  // «Quitar filtros» del estado sin coincidencias
  document.querySelectorAll('[data-limpiar]').forEach(function(b){b.onclick=function(){
    var f=b.closest('.card,main').querySelector('.filtros')||document.querySelector('.filtros');if(!f)return;
    f.querySelectorAll('.chip.on').forEach(function(c){c.click();});
    var q=f.querySelector('input[type=search]');q.value='';q.dispatchEvent(new Event('input'));q.focus();};});
  // Filas enteras clicables (tr[data-href]) sin pisar enlaces ni botones
  document.querySelectorAll('table').forEach(function(t){t.addEventListener('click',function(e){
    if(e.target.closest('a,button,form,input,summary'))return;var r=e.target.closest('tr[data-href]');
    if(r)location.href=r.dataset.href;});});
  // Vista general: mapa o tabla (se recuerda), y filtrar la cola por web
  var vistas=document.querySelectorAll('[data-vista]');
  function verVista(v){vistas.forEach(function(b){b.setAttribute('aria-pressed',b.dataset.vista===v);});
    ['mapa','tabla'].forEach(function(x){var e=document.getElementById('vista-'+x);if(e)e.hidden=x!==v;});}
  if(vistas.length){
    vistas.forEach(function(b){b.onclick=function(){verVista(b.dataset.vista);try{localStorage.setItem('pw-vista',b.dataset.vista);}catch(e){}};});
    try{if(localStorage.getItem('pw-vista')==='tabla')verVista('tabla');}catch(e){}
  }
  var cola=document.getElementById('cola'),mapa=document.querySelector('.mapa');
  document.querySelectorAll('[data-mas]').forEach(function(b){b.onclick=function(){
    b.closest('.card').querySelector('.corta').classList.remove('corta');b.parentNode.remove();};});
  if(cola&&mapa){
    var solo=document.getElementById('solo'),btns=mapa.querySelectorAll('.mw-h');
    var filtrarWeb=function(w){
      mapa.classList.toggle('elige',w!==null);
      btns.forEach(function(b){var on=b.dataset.web===w;b.setAttribute('aria-pressed',on);b.closest('.mw').classList.toggle('on',on);});
      cola.querySelectorAll('[data-app]').forEach(function(e){e.hidden=w!==null&&e.dataset.app!==w;});
      cola.querySelectorAll('.card').forEach(function(c){var t=c.querySelector('[data-corta]');
        if(t&&c.querySelector('[data-mas]')){t.classList.toggle('corta',w===null);c.querySelector('.mas').hidden=w!==null;}
        c.hidden=!c.querySelector('[data-app]:not([hidden])');});
      solo.hidden=w===null;document.getElementById('solo-nada').hidden=w===null||!!cola.querySelector('.card:not([hidden])');
      if(w!==null){var b=mapa.querySelector('.mw.on .mw-h');document.getElementById('solo-n').textContent=b.dataset.nombre;
        var f=document.getElementById('solo-f');f.hidden=!w;f.href='/vulnerabilidades?app='+encodeURIComponent(w);}
    };
    btns.forEach(function(b){b.onclick=function(){filtrarWeb(b.getAttribute('aria-pressed')==='true'?null:b.dataset.web);};});
    document.getElementById('solo-x').onclick=function(){filtrarWeb(null);};
  }
  // Tema claro / oscuro (por defecto, el del sistema)
  var tema=document.getElementById('tema');
  if(tema){tema.onclick=function(){
    var raiz=document.documentElement,act=raiz.dataset.theme||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
    var nuevo=act==='dark'?'light':'dark';raiz.dataset.theme=nuevo;try{localStorage.setItem('pw-tema',nuevo);}catch(e){}};}
  // Menú en pantallas estrechas
  var menu=document.getElementById('menu');
  if(menu){menu.onclick=function(){menu.setAttribute('aria-expanded',document.getElementById('side').classList.toggle('abierto'));};}
  // Recarga mientras hay trabajo en curso, sin cortar un diálogo, un menú ni lo que se esté escribiendo
  var cada=+document.body.dataset.refrescar;
  if(cada){setInterval(function(){
    var a=document.activeElement;
    if((dlg&&dlg.open)||(menu&&menu.getAttribute('aria-expanded')==='true')||document.querySelector('[data-enviado]')
      ||(a&&/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)))return;
    location.reload();},cada*1000);}
  // Selector de app: cambia el filtro y vuelve a una página que lo respete
  var sel=document.getElementById('sel-app');
  if(sel){sel.addEventListener('change',function(){
    var ruta=location.pathname.indexOf('/plan/')===0?'/correcciones':location.pathname;
    location.href=ruta+'?app='+encodeURIComponent(sel.value);});}
  // Chat simulado: bajar al final
  var chat=document.querySelector('.tg-chat');if(chat){var ancla=document.querySelector(location.hash||'#nada');
    chat.scrollTop=ancla&&chat.contains(ancla)?ancla.offsetTop-80:chat.scrollHeight;}
})();
"""
