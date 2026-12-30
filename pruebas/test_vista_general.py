"""Vista general: qué corrige cada actualización, el titular y el mapa (sin red ni Docker)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vigilante"))

from vigilante import config, panel  # noqa: E402
from vigilante.motor import Vigilante  # noqa: E402

CTX = {"app": "", "msg": "", "csrf": "x", "usuario": "u"}


def comp(nombre, version, app="web"):
    return {"nombre": nombre, "version": version, "tipo": "paquete", "ecosistema": "npm", "origen": "fichero", "detalle": "",
            "contenedor": "", "app": app, "equipo": "", "clave": f"{app}::npm:{nombre}@{version}"}


def fallo(c, id_, sev="ALTA", fix=(), kev=False):
    return {"id": id_, "componente": c["clave"], "nombre": c["nombre"], "version": c["version"], "resumen": "r", "cvss": 7.5,
            "severidad": sev, "kev": kev, "epss": 0.1, "corregido_en": list(fix), "referencias": [], "alias": [], "fuente": "NVD",
            "publicado": "2026-01-02", "critico": sev == "CRITICA", "app": c["app"]}


class VistaGeneral(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cfg = config.cargar("/no/existe.toml")
        cfg["general"]["carpeta_datos"] = self.tmp.name
        cfg["deteccion"].update(docker=False, rutas_proyecto=[])
        cfg["mantenimiento"]["carpeta"] = os.path.join(self.tmp.name, "mant")
        cfg["panel"].update(usuario="u", clave="clave-larga-12")
        self.v = Vigilante(cfg)
        self.p = panel.Panel(self.v)

    def tearDown(self):
        self.tmp.cleanup()

    def cargar(self, comps, hs, **extra):
        self.v.estado.update(componentes=comps, hallazgos={f"{h['componente']}|{h['id']}": h for h in hs},
                             ciclos=[{"fin": "2026-12-30T10:00:00"}], **extra)

    def test_mejor_version(self):
        c = comp("php", "8.1.2")
        hs = [fallo(c, "a", fix=["8.1.20"]), fallo(c, "b", fix=["8.1.31", "8.2.27"]), fallo(c, "c")]
        # la más baja que corrige el máximo; lo que no tiene arreglo no cuenta como corregido
        self.assertEqual(self.p._mejor_version(hs), ("8.1.31", 2))
        self.assertEqual(self.p._mejor_version([fallo(c, "c"), fallo(c, "EOL", fix=["rama 8.4"])]), (None, 0))

    def test_titular_y_orden(self):
        a, b = comp("axios", "0.21.0"), comp("lodash", "4.17.15")
        self.cargar([a, b], [fallo(a, "1", fix=["0.30.2"]), fallo(b, "2", "CRITICA", ["4.17.21"], True), fallo(b, "3")])
        html = self.p.inicio(CTX)
        self.assertIn("2 actualizaciones corrigen 2 de tus 3 vulnerabilidades", html)
        self.assertIn("Empieza por la urgente", html)
        self.assertLess(html.index('class="urg"'), html.index("Importante"))

    def test_no_dice_todo_al_dia_si_fallo_una_fuente(self):
        self.cargar([comp("axios", "1.0.0")], [], fallos_fuentes=["OSV (dependencias)"])
        html = self.p.inicio(CTX)
        self.assertNotIn("Todo al día", html)
        self.assertIn("está incompleto", html)
        self.v.estado["fallos_fuentes"] = []
        self.assertIn("Todo al día", self.p.inicio(CTX))

    def test_detalle_y_escape(self):
        c = comp('x"><script>alert(1)</script>', "1.0", 'w"&<b>')
        self.cargar([c, comp("bien", "2.0", c["app"])], [fallo(c, "CVE-1", fix=["1.1"])])
        for html in (self.p.inicio(CTX), self.p.vulnerabilidades({**CTX, "app": c["app"]})):
            self.assertNotIn("<script>alert(1)", html)
            self.assertNotIn("w\"&<b>", html)
        self.assertIn("Actualizar corrige 1 de 1 fallo", html)
        self.assertIn("1 componente sin fallos", html)

    def test_muchas_webs_y_componentes_sin_app(self):
        comps = [comp(f"p{i}", "1.0", f"web{i:02d}") for i in range(14)] + [comp("suelto", "1.0", "")]
        self.cargar(comps, [fallo(comps[0], "1", fix=["2.0"]), fallo(comps[-1], "2", fix=["2.0"])])
        html = self.p.inicio(CTX)
        self.assertIn("13 webs sin fallos", html)
        self.assertIn('data-web=""', html)


if __name__ == "__main__":
    unittest.main()
