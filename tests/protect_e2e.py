"""Browser test of the live protection. Usage: python tests/protect_e2e.py [URL] [screenshot_dir]"""
import re, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright
URL = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000").rstrip("/"); SHOTS = Path(sys.argv[2]) if len(sys.argv) > 2 else None; n = 0
def ok(name, c, info=""):
    global n
    assert c, f"FAILED: {name} {info}"; n += 1; print("ok", name, info)
with sync_playwright() as p:
    b = p.chromium.launch(); c = b.new_context(viewport=dict(width=1280, height=900), accept_downloads=True); g = c.new_page(); errs = []; g.on("pageerror", lambda e: errs.append(str(e)))
    def shot(x, page=None):
        if SHOTS: (page or g).screenshot(path=str(SHOTS / f"{x}.png"))
    g.goto(URL); g.wait_for_selector("#add"); ok("opens on Protect", "Protect a real website" in g.inner_text("h1"))
    g.wait_for_timeout(800)
    if g.is_visible("#nostore"): print("SKIPPED: storage is not connected on this server"); raise SystemExit(0)
    g.fill("#u", "not a site"); g.click("#add button"); g.locator("#ae", has_text="full website").wait_for(); ok("bad address explained", True)
    g.fill("#u", "https://example.com/login"); shot("protect_home"); g.click("#add button"); g.locator("#live", has_text="Live").wait_for(); ok("website added", g.inner_text("h1") == "https://example.com")
    ok("protection locked until ownership is proven", "not proven" in g.inner_text("#banner")); g.check("[value=protect]"); g.locator("#toast.on", has_text="own the site").wait_for(); ok("cannot switch on without proof", True)
    g.click("#vf"); g.locator("#ve").filter(has_text=re.compile("found|answer|exist")).wait_for(timeout=20000); ok("ownership check answers", True, g.inner_text("#ve"))
    for k, t in (("php", "netsentinel.php"), ("http", "curl -X POST"), ("proxy", "guard/proxy.js"), ("node", "netsentinel.mjs")): g.click(f"[data-kind={k}]"); ok(f"code for {k}", t in g.inner_text("#code"))
    ok("QR code drawn", g.locator("#qr svg path").count() > 0); link = g.get_attribute('a[href*="test-login"]', "href")
    ph = b.new_context(**p.devices["Pixel 7"]); t = ph.new_page(); t.goto(link); t.fill("#p", "Shaden123"); t.click("#f button"); t.locator("#m", has_text="logged in").wait_for(); ok("test login: right password", True)
    for i in range(4): t.fill("#p", f"wrong{i}"); t.click("#f button"); t.locator("#m", has_text=f"Attempt {i+1}").wait_for()
    shot("phone_try", t); t.fill("#p", "wrong5"); t.click("#f button"); t.locator("h1", has_text="You are blocked").wait_for(); ok("fifth wrong password is blocked", True, t.inner_text("#box p")); shot("phone_blocked", t)
    t.reload(); t.fill("#p", "Shaden123"); t.click("#f button"); t.locator("h1", has_text="You are blocked").wait_for(); ok("still blocked after reload, even with the right password", True)
    g.locator("#alerts", has_text="Password guessing").wait_for(timeout=12000); f = g.inner_text("#feed"); ok("dashboard updates by itself", "Wrong password" in f and "Android" in f and "Blocked" in f); shot("protect_site")
    ok("username masked", "student@test.com" not in f and "st*****@test.com" in f)
    with g.expect_download() as d: g.click("#rp")
    ok("report", "Password guessing" in Path(d.value.path()).read_text())
    g.locator("[data-ub]").first.click(); g.locator("#blocks", has_text="Nobody").wait_for(); t.reload(); t.fill("#p", "Shaden123"); t.click("#f button"); t.locator("#m", has_text="logged in").wait_for(); ok("unblock works on the phone", True)
    g.fill("[name=ip]", "999.9.9.9"); g.click("#fb button[type=button] >> nth=0"); g.locator("#be", has_text="valid IP").wait_for(); g.fill("[name=ip]", "8.8.8.8"); g.click("#fb button >> nth=0"); g.locator("#blocks", has_text="8.8.8.8").wait_for(); ok("block by hand", True)
    g.fill("[name=ip]", "8.8.8.8"); g.click("#al"); g.locator("#blocks", has_text="Always allowed").wait_for(); ok("always allow", True)
    g.uncheck("#tt"); time.sleep(1); t.reload(); t.fill("#p", "x"); t.click("#f button"); t.locator("#m", has_text="turned off").wait_for(); ok("test page can be turned off", True)
    s = g.evaluate("JSON.parse(localStorage.getItem('netsentinel-sites'))[0]"); o = b.new_context().new_page(); o.goto(f"{URL}/#protect/{s['id']}/{s['dash']}"); o.locator("#live", has_text="Live").wait_for(); ok("private link opens on another device", s["dash"] not in o.url)
    g.set_viewport_size(dict(width=375, height=740)); g.wait_for_timeout(300); w = g.evaluate("document.documentElement.scrollWidth"); ok("phone layout", w <= 375, str(w))
    g.click("#rm"); g.click("#rm"); g.wait_for_selector("#add"); o.reload(); o.locator("#live", has_text="no longer").wait_for(timeout=9000); ok("remove deletes the data", True)
    ok("no browser errors", not errs, str(errs)); print(f"{n} protection checks passed")
