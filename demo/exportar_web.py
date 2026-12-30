"""Genera web/: una copia ESTÁTICA y navegable del panel, con datos inventados, para publicarla en
GitHub Pages, Cloudflare Pages o cualquier hosting de ficheros.

    python3 demo/exportar_web.py          (Python 3.12, sin dependencias ni red; tarda unos segundos)

Arranca la demo en local, pide un par de correcciones, guarda cada página y reescribe los enlaces. Lo que
en el panel modificaría algo, aquí solo avisa o salta a la página con el resultado. Los identificadores
son DEMO-…, no CVE reales, para no atribuir a un CVE de verdad una descripción inventada.
Vuelve a lanzarlo cuando cambie el diseño: web/ se genera entera, no la edites a mano.
"""
import html as H
import http.cookiejar
import json
import os
import random
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
RAIZ = os.path.dirname(AQUI)
SALIDA = os.path.join(RAIZ, "web")
REPO = "https://github.com/xv0rtex/patchwarden"
PUERTO = int(os.environ.get("DEMO_PUERTO", "8099"))
CLAVE = "clave-solo-para-exportar"
TMP = os.path.join(tempfile.gettempdir(), "patchwarden-demo")
os.environ.update(DEMO_DIR=TMP, DEMO_PUERTO=str(PUERTO), DEMO_CLAVE=CLAVE, DEMO_USUARIO="demo", DEMO_URL="")
sys.path[:0] = [AQUI, os.path.join(RAIZ, "vigilante")]

import demo  # noqa: E402
from vigilante import compatibilidad, fuentes, motor  # noqa: E402
from vigilante.modelo import Hallazgo, severidad_por_cvss  # noqa: E402
from vigilante.versiones import comparar  # noqa: E402

# ------------------------------------------------------------------ datos inventados
# componente: (críticas, altas, medias, bajas, versión que las corrige)
FALLOS = {"php": (5, 18, 20, 2, "8.1.31"), "nginx": (0, 3, 4, 0, "1.28.1"), "mysql": (0, 2, 120, 26, "8.0.46"),
          "java": (0, 1, 0, 0, "17.0.17"), "twig/twig": (1, 5, 4, 5, "3.14.1"), "axios": (0, 12, 12, 1, "0.30.2"),
          "guzzlehttp/guzzle": (0, 4, 9, 0, "7.4.5"), "guzzlehttp/psr7": (0, 0, 6, 0, "2.4.5"),
          "lodash": (0, 2, 3, 0, "4.17.21")}
TEXTOS = ["Uso de memoria ya liberada en el analizador: una petición preparada permite ejecutar código.",
          "Validación insuficiente: permite saltarse restricciones de acceso detrás de un proxy inverso.",
          "Desbordamiento de memoria al procesar cabeceras multipart mal formadas.",
          "Peticiones a servidores del atacante mediante redirecciones, con reenvío de credenciales.",
          "Escape del entorno aislado de plantillas, que permite llamar a métodos restringidos."]
RAMAS = {"php": ("8.1", "2025-12-31", "8.1.31"), "nginx": ("1.25", "2024-05-29", "1.25.5"),
         "mysql": ("8.0", "2026-04-30", "8.0.46"), "java": ("17", "2029-10-31", "17.0.17")}


def inventar(c) -> list[Hallazgo]:
    if c.nombre not in FALLOS:
        return []
    *cuantos, fix = FALLOS[c.nombre]
    r, out = random.Random(c.nombre), []
    for nivel, (n, (a, b)) in enumerate(zip(cuantos, ((9.0, 9.8), (7.0, 8.8), (4.2, 6.8), (2.1, 3.9)))):
        for i in range(n):
            anyo, nota = r.randint(2022, 2026), round(r.uniform(a, b), 1)
            out.append(Hallazgo(
                id=f"DEMO-{anyo}-{r.randint(10000, 59999)}", componente=c.clave, nombre=c.nombre, version=c.version,
                resumen=r.choice(TEXTOS), cvss=nota, severidad=severidad_por_cvss(nota), kev=nivel == 0 and i < 2,
                epss=None, corregido_en=[fix] if r.random() > .1 else [], fuente="Datos de demo",
                publicado=f"{anyo}-0{r.randint(1, 9)}-1{r.randint(0, 9)}"))
    return out


class _NVD:
    def __init__(self, *_): pass
    def buscar(self, c): return inventar(c)


class _OSV(_NVD):
    def buscar(self, cs): return [h for c in cs if c.tipo == "paquete" for h in inventar(c)]


def _soporte(_cache, c):
    if c.nombre not in RAMAS:
        return None, {}
    rama, fin, ultima = RAMAS[c.nombre]
    return None, {"rama": rama, "fin_soporte": fin, "ultima_de_rama": ultima, "sin_soporte": fin < time.strftime("%Y-%m-%d"),
                  "desactualizada": comparar(ultima, c.version) > 0}


def _sin_red(*_a, **_k):
    raise RuntimeError("la demo estática no consulta la red")


def simular():
    fuentes.NVD, fuentes.OSV, fuentes.fin_de_soporte = _NVD, _OSV, _soporte
    fuentes.cargar_kev = lambda _c: set()
    buscar = motor.Vigilante.buscar

    def con_epss(self, comps):            # el motor solo pide EPSS de los CVE; aquí se inventa
        hs = buscar(self, comps)
        for h in hs:
            h.epss = random.Random(h.id).random() ** 6 * .48
        return hs
    motor.Vigilante.buscar = con_epss
    fuentes.peticion = compatibilidad.peticion = _sin_red
    socket.gethostname = lambda: "srv-madrid"


# ------------------------------------------------------------------ navegador mínimo
class Cliente:
    def __init__(self):
        self.base = f"http://127.0.0.1:{PUERTO}"
        self.o = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def get(self, ruta: str) -> str:
        return self.o.open(self.base + ruta, timeout=30).read().decode()

    def post(self, ruta: str, **datos) -> str:
        if ruta != "/entrar":
            datos["csrf"] = re.search(r'name="csrf" value="([^"]+)"', self.get("/ajustes/general")).group(1)
        return self.o.open(self.base + ruta, urllib.parse.urlencode(datos).encode(), timeout=60).read().decode()

    def planes(self) -> dict:
        carpeta = os.path.join(TMP, "datos", "planes")
        ps = [json.load(open(os.path.join(carpeta, f), encoding="utf-8")) for f in os.listdir(carpeta) if f.endswith(".json")]
        return {p["id"]: p for p in ps}

    def esperar(self, condicion, que: str, s=90):
        fin = time.time() + s
        while time.time() < fin:
            try:
                if condicion():
                    return
            except (OSError, ValueError):
                pass
            time.sleep(.3)
        sys.exit(f"No ha terminado a tiempo: {que}")


# ------------------------------------------------------------------ páginas y enlaces
CON_APP = {"/": "index", "/vulnerabilidades": "vulnerabilidades", "/componentes": "componentes",
           "/correcciones": "correcciones", "/mantenimiento": "mantenimiento"}
AJUSTES = ("general", "avisos", "claude", "consumo", "reglas", "equipos", "cuenta")


def fichero(ruta: str, app: str = "") -> str | None:
    """Fichero que corresponde a una ruta del panel."""
    if ruta in CON_APP:
        return CON_APP[ruta] + (f"-{app.replace('/', '-')}" if app else "") + ".html"
    if ruta == "/ajustes":
        return "ajustes-general.html"
    if ruta.startswith(("/ajustes/", "/plan/")):
        return ruta[1:].replace("/", "-") + ".html"
    return "telegram.html" if ruta == "/demo" else None


def enlace(url: str, app: str) -> str:
    """Enlace del panel -> enlace relativo; sin app explícita se queda en la que se está viendo."""
    u = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    destino = fichero(u.path, q.pop("app", app))
    if not destino:
        return "#"
    return destino + (f"?{urllib.parse.urlencode(q)}" if q else "") + (f"#{u.fragment}" if u.fragment else "")


GUION = r"""
(function(){
  // Demo estática: nada se envía; se avisa o se salta a la página con el resultado
  var IR=__IR__;
  function avisar(t){var v=document.querySelector('.toast');if(v)v.remove();
    var d=document.createElement('div');d.className='toast';d.setAttribute('role','status');d.textContent=t;
    document.body.appendChild(d);setTimeout(function(){d.remove();},6000);}
  function accion(f){
    var a=f.getAttribute('action')||'',dec=f.querySelector('[name=decision]');
    if(/\/todo$/.test(a)&&dec&&dec.value==='rechazado')a='';
    if(IR[a]){location.href=IR[a];return;}
    f.querySelectorAll('[aria-busy]').forEach(function(b){b.removeAttribute('aria-busy');});
    ['ok','enviado'].forEach(function(k){delete f.dataset[k];});
    f.querySelectorAll('input[name=confirmar],input[name=modelo],input[name=esfuerzo]').forEach(function(i){if(i.type==='hidden')i.remove();});
    avisar(f.dataset.claude?'Demo estática: en el panel real, Claude empezaría ahora a preparar la corrección.'
      :'Demo estática: en el panel real esto sí tendría efecto.');
  }
  HTMLFormElement.prototype.submit=function(){accion(this);};
  document.addEventListener('submit',function(e){var f=e.target;
    if(f.getAttribute('method')==='dialog'||f.dataset.confirmar)return;
    e.preventDefault();e.stopPropagation();accion(f);},true);
  var pedir=window.fetch;
  window.fetch=function(u,o){var m=/^\/api\/claude\/estimacion\?(.*)$/.exec(u);if(!m)return pedir(u,o);
    return pedir('estimaciones.json').then(function(r){return r.json();}).then(function(d){
      return {ok:!!d[m[1]],json:function(){return d[m[1]];}};});};
})();
"""


def sustituir(texto: str, viejo: str, nuevo: str) -> str:
    if viejo not in texto:
        sys.exit(f"Ha cambiado el JavaScript del panel y ya no está: {viejo}")
    return texto.replace(viejo, nuevo)


def estatica(pagina: str, ruta: str, app: str, apps: list[str], ir: dict) -> str:
    base = ruta if ruta in CON_APP else "/correcciones"
    destinos = json.dumps({a: fichero(base, a) for a in ["", *apps]}, ensure_ascii=False)
    webs = json.dumps({a: fichero("/vulnerabilidades", a) for a in apps}, ensure_ascii=False)
    pagina = sustituir(pagina, "location.href=ruta+'?app='+encodeURIComponent(sel.value);", f"location.href=({destinos})[sel.value];")
    pagina = sustituir(pagina, "f.href='/vulnerabilidades?app='+encodeURIComponent(w);", f"f.href=({webs})[w];")
    aviso = (f'<div class="aviso-demo"><b>DEMO</b>Copia estática del panel con datos inventados. '
             f'<a href="{REPO}">Código e instalación en GitHub</a></div>')
    pagina = re.sub(r'<div class="aviso-demo">.*?</div>', aviso, pagina, count=1, flags=re.S)
    pagina = re.sub(r'<input type="hidden" name="csrf"[^>]*>', "", pagina)
    pagina = re.sub(r"<noscript>.*?</noscript>", "", pagina, flags=re.S)
    pagina = re.sub(r'<body data-refrescar="\d+">', "<body>", pagina)
    pagina = re.sub(r'((?:data-)?href=)(["\'])(/[^"\']*)\2',
                    lambda m: f'{m[1]}"{H.escape(enlace(H.unescape(m[3]), app), quote=True)}"', pagina)
    pagina = pagina.replace("Web de ejemplo (DEMO)", "Demo")
    pagina = pagina.replace("</title>", '</title><meta name="description" content="Demo de Patchwarden: vigila las versiones de tus '
                            'webs en Docker y prepara la corrección de sus vulnerabilidades.">', 1)
    i = pagina.rindex("<script>")
    return pagina[:i] + "<script>" + GUION.replace("__IR__", json.dumps(ir)) + "</script>\n" + pagina[i:]


def main():
    simular()
    shutil.rmtree(TMP, ignore_errors=True)
    threading.Thread(target=demo.main, daemon=True).start()
    c = Cliente()
    c.esperar(lambda: c.get("/salud") == "ok", "el arranque")
    c.post("/entrar", usuario="demo", clave=CLAVE, volver="/")
    estado = lambda: json.loads(c.get("/api/estado"))  # noqa: E731
    c.esperar(lambda: estado().get("ciclos"), "el análisis")
    comps = estado()["componentes"]
    apps = sorted({x["app"] for x in comps if x.get("app")})
    clave = {x["nombre"]: x["clave"] for x in comps if x["app"] == "ejemplo"}
    for nombre in ("php", "twig/twig"):
        c.post("/api/claude/resolver", clave=clave[nombre], confirmar="si")
    c.esperar(lambda: sum(p["estado"] == "pendiente_aprobacion" for p in c.planes().values()) == 2, "los planes")

    ids = {p["componente"]["nombre"]: i for i, p in c.planes().items()}
    php, ir = ids["php"], {}
    for i in ids.values():
        if i == php:
            ir[f"/api/plan/{i}/todo"] = ir[f"/api/plan/{i}/aplicar"] = f"plan-{i}-aplicado.html"
            ir[f"/api/plan/{i}/revertir"] = f"plan-{i}-revertido.html"

    paginas = {}
    def guardar(ruta, app="", nombre=None):  # noqa: E306
        q = "?" + urllib.parse.urlencode({"app": app})
        paginas[nombre or fichero(ruta, app)] = estatica(c.get(ruta + q), ruta, app, apps, ir)

    for ruta in CON_APP:
        for app in ["", *apps]:
            guardar(ruta, app)
    for a in AJUSTES:
        guardar(f"/ajustes/{a}")
    for i in ids.values():
        guardar(f"/plan/{i}")
    guardar("/demo")
    # lo que pide el diálogo «Corregir con Claude» al abrirse
    consultas = {H.unescape(q) for p in paginas.values() for q in re.findall(r'data-claude="([^"]*)"', p)}
    estimaciones = {q: json.loads(c.get("/api/claude/estimacion?" + q)) for q in sorted(consultas)}
    # el plan de php, aplicado y revertido
    c.post(f"/api/plan/{php}/todo", decision="aprobado", confirmar="si")
    c.esperar(lambda: c.planes()[php]["estado"] == "aplicado", "la aplicación")
    guardar(f"/plan/{php}", nombre=f"plan-{php}-aplicado.html")
    c.post(f"/api/plan/{php}/revertir", confirmar="si")
    c.esperar(lambda: c.planes()[php]["estado"] == "revertido", "la reversión")
    guardar(f"/plan/{php}", nombre=f"plan-{php}-revertido.html")

    # nombres estables entre generaciones (los identificadores de plan son aleatorios) y rutas presentables
    def limpiar(t: str) -> str:
        for nombre, i in ids.items():
            t = t.replace(i, "demo-" + nombre.split("/")[0])
        return t.replace(TMP, "/srv/demo")
    paginas = {limpiar(n): limpiar(p) for n, p in paginas.items()}

    # comprobación: ningún enlace roto ni ruta absoluta
    malos = []
    for nombre, p in paginas.items():
        for u in re.findall(r'(?:data-)?href="([^"]*)"', p):
            f = H.unescape(u).split("?")[0].split("#")[0]
            if f.startswith("/") or (f.endswith(".html") and "://" not in f and f not in paginas):
                malos.append(f"{nombre}: {u}")
    if malos:
        sys.exit("Enlaces sin página:\n  " + "\n  ".join(sorted(set(malos))[:20]))

    os.makedirs(SALIDA, exist_ok=True)
    for f in os.listdir(SALIDA):
        if f.endswith((".html", ".json")) and f not in paginas:
            try:
                os.remove(os.path.join(SALIDA, f))
            except OSError:
                print(f"  aviso: no se ha podido borrar la página antigua {f}")
    for nombre, p in paginas.items():
        with open(os.path.join(SALIDA, nombre), "w", encoding="utf-8") as f:
            f.write(p)
    with open(os.path.join(SALIDA, "estimaciones.json"), "w", encoding="utf-8") as f:
        json.dump(estimaciones, f, ensure_ascii=False)
    open(os.path.join(SALIDA, ".nojekyll"), "w").close()       # GitHub Pages: servir los ficheros tal cual
    total = sum(os.path.getsize(os.path.join(SALIDA, f)) for f in os.listdir(SALIDA))
    print(f"web/ lista: {len(paginas)} páginas, {total / 1e6:.1f} MB")
    os._exit(0)


if __name__ == "__main__":
    main()
