"""Prueba en un navegador real (Chromium vía Playwright) de la interfaz de la demo recién arrancada:
filtros, paginación, aprobar/rechazar, diálogos de confirmación, aplicar, revertir, mantenimiento y
botones del Telegram simulado. Opcional: pip install playwright && playwright install chromium

    DEMO_DIR=/tmp/vig-prev DEMO_PUERTO=8094 DEMO_CLAVE=clave-de-prueba python3 demo/demo.py &
    DEMO_CLAVE=clave-de-prueba python3 pruebas/prueba_navegador.py
"""
import os, re, time
from playwright.sync_api import sync_playwright
B = os.environ.get("DEMO_URL_LOCAL", "http://127.0.0.1:8094")
DIR = os.environ.get("DEMO_DIR", "/tmp/vig-prev")
CLAVE = os.environ["DEMO_CLAVE"]
res = []
def ok(c, t): res.append((bool(c), t)); print(("OK    " if c else "FALLO ") + t)
with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width":1440,"height":900})
    pg = ctx.new_page(); err=[]
    pg.on("pageerror", lambda e: err.append(str(e)))
    # login: sin sesión todo lleva a /entrar; una contraseña mala no entra
    pg.goto(B+"/correcciones")
    ok("/entrar" in pg.url, "sin sesión, el panel pide entrar")
    pg.fill("input[name=usuario]", "demo"); pg.fill("input[name=clave]", "mala-mala-mala")
    with pg.expect_navigation(): pg.click("button:has-text('Entrar')")
    ok("incorrectos" in pg.inner_text("body"), "contraseña incorrecta: no entra")
    pg.fill("input[name=usuario]", "demo"); pg.fill("input[name=clave]", CLAVE)
    with pg.expect_navigation(): pg.click("button:has-text('Entrar')")
    ok(pg.url.endswith("/correcciones"), "tras entrar vuelve a la página pedida")
    # Claude NO trabaja solo: hay que pedirlo. Se pide php (cancelando primero) y twig desde Componentes
    pg.goto(B+"/correcciones")
    ok(pg.locator("#t-planes-activos tbody tr").count() == 0, "al empezar no hay ninguna corrección: Claude no ha hecho nada solo")
    pg.goto(B+"/componentes?app=ejemplo")
    fila_php = pg.locator("tbody tr", has=pg.locator("td:first-child b", has_text=re.compile(r"^php$")))
    fila_php.get_by_role("button", name="Corregir con Claude").click()
    texto_dialogo = pg.inner_text("#dlg-m")
    ok(pg.is_visible("dialog#dlg") and "Anthropic" in texto_dialogo and ".env" in texto_dialogo,
       "el diálogo explica qué se envía a Anthropic")
    pg.click("dialog button[value=no]"); time.sleep(.5)
    pg.goto(B+"/correcciones"); ok(pg.locator("#t-planes-activos tbody tr").count() == 0, "cancelar el diálogo no pide nada a Claude")
    for nombre in ("php", "twig/twig"):
        pg.goto(B+"/componentes?app=ejemplo")
        fila = pg.locator("tbody tr", has=pg.locator("td:first-child b", has_text=re.compile("^" + re.escape(nombre) + "$")))
        fila.get_by_role("button", name="Corregir con Claude").click()
        with pg.expect_navigation(): pg.click("#dlg-ok")
    for _ in range(40):
        pg.goto(B+"/correcciones")
        if pg.locator("#t-planes-activos tbody tr", has_text="Esperando tu decisión").count() == 2: break
        time.sleep(1)
    ok(pg.locator("#t-planes-activos tbody tr", has_text="Esperando tu decisión").count() == 2, "tras confirmar aparecen los 2 planes pedidos, esperando decisión")
    pg.goto(B+"/componentes?app=")   # vuelve a «todas las apps»

    # desplegable de apps (la demo trae varias): filtra todas las páginas y recuerda la elección
    pg.goto(B+"/")
    opciones = pg.eval_on_selector_all("#sel-app option", "os=>os.map(o=>o.value)")
    ok(len(opciones) >= 3 and opciones[0] == "", f"desplegable con todas las apps: {opciones}")
    ok(pg.locator("#t-webs tbody tr").count() == len(opciones) - 1, "tabla de webs en el resumen")
    total = int(pg.inner_text(".kpi[data-k=vulns] .kpi-v").strip())
    app = next(o for o in opciones if o and o != "ejemplo")
    with pg.expect_navigation(): pg.select_option("#sel-app", app)
    filtrado = int(pg.inner_text(".kpi[data-k=vulns] .kpi-v").strip())
    ok(filtrado < total, f"al elegir «{app}» solo se cuentan sus vulnerabilidades ({filtrado} de {total})")
    ok(pg.locator("#t-webs").count() == 0, "con una app elegida desaparece la tabla de webs")
    pg.goto(B+"/componentes")
    nombres = pg.eval_on_selector_all("table tbody tr td:first-child b", "bs=>bs.map(b=>b.textContent)")
    ok(nombres and "nginx" not in nombres, f"Componentes solo muestra los de {app}: {nombres}")
    ok(pg.eval_on_selector("#sel-app", "s=>s.value") == app, "la elección se recuerda al cambiar de página")
    with pg.expect_navigation(): pg.select_option("#sel-app", "")
    pg.goto(B+"/")
    ok(int(pg.inner_text(".kpi[data-k=vulns] .kpi-v").strip()) == total, "«Todas las apps» vuelve a mostrar todo")
    pg.screenshot(path="/tmp/caps/i-apps.png", full_page=True)
    # vulnerabilidades: filtros y paginación
    pg.goto(B+"/vulnerabilidades")
    visibles = lambda: pg.eval_on_selector_all("#t-vulns tbody tr", "rs=>rs.filter(r=>r.style.display!=='none').length")
    ok(visibles()==25, f"tabla paginada: {visibles()} filas visibles")
    pg.click("#f-mas"); ok(visibles()==75, f"Mostrar más: {visibles()}")
    pg.click(".chip[data-sev=CRITICA]"); ok(visibles()==14, f"filtro Crítica: {visibles()}")
    pg.click("#f-kev"); ok(visibles()==3, f"Crítica + solo explotadas: {visibles()}")
    pg.click("#f-kev"); pg.click(".chip[data-sev=CRITICA]"); pg.fill("#f-q","lodash"); ok(visibles()==6, f"búsqueda lodash: {visibles()}")
    pg.screenshot(path="/tmp/caps/i-vulns-filtro.png")
    # plan de php: aprobar cambio 1, rechazar 2, aplicar con diálogo, revertir
    pg.goto(B+"/correcciones")
    import glob, json
    pid = [json.load(open(f))["id"] for f in glob.glob(DIR + "/datos/planes/*.json")
           if json.load(open(f))["componente"]["nombre"] == "php"][0]
    ok(pg.locator(f"a[href='/plan/{pid}']").count() >= 1, "el plan de php aparece en Correcciones")
    pg.goto(B + f"/plan/{pid}")
    url_plan = pg.url
    with pg.expect_navigation(): pg.locator("section.cambio").nth(0).locator("button[value=aprobado]").click()
    ok("Cambio 1: aprobado" in pg.inner_text(".toast"), "aprobar cambio 1 (toast)")
    with pg.expect_navigation(): pg.locator("section.cambio").nth(1).locator("button[value=rechazado]").click()
    ok("Cambio 2: rechazado" in pg.inner_text(".toast"), "rechazar cambio 2")
    pg.click("text=Aplicar 1 cambio aprobado")
    ok(pg.is_visible("dialog#dlg"), "aparece el diálogo de confirmación")
    pg.screenshot(path="/tmp/caps/i-dialogo.png")
    with pg.expect_navigation(): pg.click("#dlg-ok")
    for _ in range(30):
        pg.goto(url_plan)
        if "Aplicado" in pg.inner_text(".top"): break
        time.sleep(1)
    ok("Aplicado" in pg.inner_text(".top"), "plan aplicado tras confirmar")
    pg.screenshot(path="/tmp/caps/i-aplicado.png", full_page=True)
    pg.click("text=Revertir a como estaba")
    with pg.expect_navigation(): pg.click("#dlg-ok")
    ok("Revertido" in pg.inner_text(".toast"), "revertir con confirmación")
    # cancelar en el diálogo no hace nada
    pg.goto(B+"/mantenimiento"); pg.click("text=Poner en mantenimiento"); pg.click("dialog button[value=no]")
    time.sleep(.5); ok("está en línea" in pg.inner_text("main"), "cancelar en el diálogo no cambia nada")
    pg.click("text=Poner en mantenimiento")
    with pg.expect_navigation(): pg.click("#dlg-ok")
    ok("modo mantenimiento" in pg.inner_text("main"), "activar mantenimiento")
    pg.click("text=Volver a poner en línea")
    with pg.expect_navigation(): pg.click("#dlg-ok")
    ok("está en línea" in pg.inner_text("main"), "desactivar mantenimiento")
    # Telegram simulado: rechazar todo el plan de twig con el botón
    pg.goto(B+"/demo")
    m = pg.locator(".tg-m", has_text=re.compile(r"Propuesta de corrección · .*twig")).first
    mid = m.get_attribute("id")
    with pg.expect_navigation(): pg.locator(f"#{mid} + .tg-k button", has_text="Rechazar todo").click()
    ok("rechazado" in pg.inner_text(".toast").lower(), f"Telegram simulado: {pg.inner_text('.toast')}")
    pg.screenshot(path="/tmp/caps/i-telegram.png")
    # Ajustes: cambiar una regla, probar Telegram (llega al bot simulado) y ver el consumo
    pg.goto(B+"/ajustes/reglas")
    pg.fill("input[name='reglas.cvss_critico']", "8.5")
    with pg.expect_navigation(): pg.locator("form", has=pg.locator("input[name='reglas.cvss_critico']")).get_by_role("button", name="Guardar").click()
    ok("Guardado" in pg.inner_text(".toast") and pg.input_value("input[name='reglas.cvss_critico']") == "8.5",
       "Ajustes › Reglas: se guarda y se queda")
    pg.goto(B+"/ajustes/avisos")
    ok("DEMO" not in pg.inner_text("main") and pg.locator("input[name='avisos.telegram_token']").get_attribute("value") is None,
       "el token del bot no se envía al navegador")
    with pg.expect_navigation(): pg.click("button:has-text('Guardar y enviar prueba') >> nth=0")
    ok("Prueba enviada por telegram" in pg.inner_text(".toast"), f"prueba de Telegram: {pg.inner_text('.toast')}")
    pg.goto(B+"/demo"); ok("mensaje de prueba" in pg.inner_text(".tg-chat"), "el mensaje de prueba llega al bot simulado")
    pg.goto(B+"/ajustes/consumo"); ok(pg.locator("#t-consumo tbody tr").count() >= 2, "Ajustes › Consumo: una fila por ejecución de Claude")
    for ancho in (390, 1440):
        pg.set_viewport_size({"width": ancho, "height": 900})
        for pes in ("avisos", "consumo", "cuenta"):
            pg.goto(B+f"/ajustes/{pes}")
            ok(pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"),
               f"/ajustes/{pes} sin scroll horizontal a {ancho}px")
            pg.screenshot(path=f"/tmp/caps/i-ajustes-{pes}-{ancho}.png", full_page=True)
    pg.set_viewport_size({"width": 1440, "height": 900})
    with pg.expect_navigation(): pg.click(".side-user button.salir")
    ok("/entrar" in pg.url, "salir cierra la sesión")
    pg.goto(B+"/correcciones"); ok("/entrar" in pg.url, "tras salir, el panel vuelve a pedir entrar")
    ok(not err, f"sin errores JS {err}")
    b.close()
print(sum(c for c,_ in res), "/", len(res))
