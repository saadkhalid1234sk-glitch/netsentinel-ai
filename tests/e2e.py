"""Browser test of every feature. Usage: python tests/e2e.py [URL] [screenshot_dir]"""
import json, sys, tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
SHOTS = Path(sys.argv[2]) if len(sys.argv) > 2 else None
done = []
def ok(name, cond, info=""):
    assert cond, f"FAILED: {name} {info}"; done.append(name); print("ok", name, info)
with sync_playwright() as p:
    b = p.chromium.launch(); c = b.new_context(viewport=dict(width=1280, height=800), accept_downloads=True); g = c.new_page(); errs = []
    g.on("pageerror", lambda e: errs.append(str(e))); g.on("console", lambda m: m.type == "error" and "fonts.g" not in m.text and "fonts.g" not in str(m.location) and errs.append(m.text))
    def shot(n):
        if SHOTS: g.wait_for_timeout(300); g.screenshot(path=str(SHOTS / f"{n}.png"))
    def go(h):
        g.click(f'nav a[data-g~="{h}"]'); g.wait_for_selector(f'nav a.on[data-g~="{h}"]')
        if g.locator(f'#sub a[href="#{h}"]').count(): g.click(f'#sub a[href="#{h}"]'); g.wait_for_selector(f'#sub a.on[href="#{h}"]')
    def dl(sel):
        with g.expect_download() as d: g.click(sel)
        return d.value.suggested_filename, Path(d.value.path()).read_text()
    stat = lambda i: g.locator("#stats .num").nth(i).inner_text()
    g.goto(URL + "/#monitor"); g.wait_for_selector("#go"); ok("page loads", g.title() == "NetSentinel AI")
    g.click("#one"); ok("single step", stat(0) == "1")
    g.select_option("#speed", "15"); g.click("#go"); g.wait_for_timeout(9000); g.click("#go"); n = stat(0); g.wait_for_timeout(500)
    ok("replay runs and pauses", int(n) > 40 and stat(0) == n, n); ok("alerts and automatic blocks", int(stat(1)) > 5 and int(stat(3)) > 0, f"alerts {stat(1)} blocked {stat(3)}")
    ok("firewall drops blocked sources", int(stat(2)) > 0, stat(2)); shot("monitor")
    go("agent"); g.wait_for_selector(".inc"); total = g.locator(".inc").count()
    seen = set()
    for i in range(min(total, 12)):
        g.locator(".inc").nth(i).click(); g.click("#run"); g.wait_for_selector("#rep", timeout=20000); seen.add(g.locator("#trace h2 .v").inner_text())
    ok("agent investigates", len(seen) >= 2, str(seen)); name, rep = dl("#rep"); ok("agent report download", name.startswith("INC-") and "## Decision" in rep, name)
    for i in range(total):
        g.locator(".inc").nth(i).click()
        if not g.locator("#rep").count(): g.click("#run"); g.wait_for_selector("#rep", timeout=20000)
        if g.locator("#ap").count(): g.click("#ap"); ok("approve block from agent", g.locator("#ap").count() == 0); break
    else: raise SystemExit("no incident could be approved")
    shot("agent")
    go("prevention"); rows = lambda: g.locator("[data-un]").count(); n = rows(); ok("block list filled", n > 0, str(n)); shot("prevention")
    g.fill("#addB input", "999.1.1.1"); g.click("#addB button"); ok("bad IP rejected", "valid IPv4" in g.inner_text("#eB"))
    g.fill("#addB input", "203.0.113.250"); g.click("#addB button"); ok("manual block", rows() == n + 1)
    ok("rules preview", "203.0.113.250 -j DROP" in g.inner_text("#rules")); name, r = dl("#ex"); ok("iptables export", name.endswith(".sh") and "203.0.113.250" in r)
    g.select_option("#fmt", "nftables"); name, r = dl("#ex"); ok("nftables export", name.endswith(".nft") and "elements" in r)
    g.fill("#addA input", "203.0.113.250"); g.click("#addA button"); ok("allowlist removes block", rows() == n and g.locator("[data-dis]").count() == 1)
    g.fill("#addB input", "203.0.113.250"); g.click("#addB button"); ok("allowlisted IP cannot be blocked", "allowlist" in g.inner_text("#eB"))
    g.click("[data-dis]"); g.locator("[data-un]").first.click(); ok("unblock and remove", rows() == n - 1 and g.locator("[data-dis]").count() == 0)
    g.check("[value=manual]"); g.reload(); g.wait_for_selector("[value=manual]"); ok("settings survive reload", g.is_checked("[value=manual]") and rows() == n - 1)
    go("monitor"); g.click("#reset"); ok("reset", stat(0) == "0")
    for _ in range(40): g.click("#one")
    ok("manual mode never auto-blocks", g.locator("#flows .v.block").count() == 0 and g.locator("#flows .v.escalate").count() > 0)
    go("analyze")
    hits = 0                       # the model is right about 9 times in 10, so judge 50 samples, not 5
    for f in ("Normal", "DoS", "Probe", "R2L", "U2R") * 10:
        g.click(f'[data-s="{f}"]'); t = g.locator("#res .v").first.inner_text(); hits += (t == "Normal") == (f == "Normal")
    ok("example buttons give verdicts", hits >= 35, f"{hits}/50 correct on random real samples")
    for _ in range(10):
        g.click('[data-s="DoS"]')
        if "What raised" in g.inner_text("#res"): break
    ok("explanation shown", "What raised" in g.inner_text("#res")); shot("analyze")
    g.fill("#f_src_bytes", "-5"); g.click("#one button"); ok("bad input rejected", "negative" in g.inner_text("#res"))
    g.fill("#f_src_bytes", ""); g.click("#one button"); ok("empty input rejected", "must be a number" in g.inner_text("#res"))
    name, csv = dl("#tmpl"); t = tempfile.mkdtemp(); f = Path(t) / "a.csv"; f.write_text(csv + "\n" + ",".join(["x"] * 42)); g.set_input_files("#csv", str(f)); g.wait_for_selector("#dl")
    s = g.inner_text("#batch"); ok("CSV upload", "60 connections" in s and "1 invalid" in s, s.split("\n")[0]); name, r = dl("#dl"); ok("results download", len(r.splitlines()) == 61)
    f = Path(t) / "b.csv"; f.write_text("a,b\n1,2"); g.set_input_files("#csv", str(f)); g.locator("#batch", has_text="Expected").wait_for(); ok("bad CSV explained", "Expected" in g.inner_text("#batch"))
    f = Path(t) / "x.csv"; row = csv.splitlines()[1].split(","); row[-1] = "<img src=x onerror=alert(1)>"; f.write_text(csv.splitlines()[0] + "\n" + ",".join(row)); g.set_input_files("#csv", str(f)); g.locator("#batch", has_text="onerror").wait_for(); ok("HTML in CSV is escaped", g.locator("#batch img").count() == 0)
    go("attacks"); ok("attack pictures", g.locator("[data-scene] svg").count() == 4)
    a = g.locator('[data-scene="dos"]').inner_html(); g.wait_for_timeout(400); ok("attack pictures move", a != g.locator('[data-scene="dos"]').inner_html())
    g.locator("#fam-DoS summary").click(); ok("attack types listed", "SYN flood" in g.inner_text("#fam-DoS")); shot("attacks")
    go("how"); g.click("#next"); ok("story next", "Scene 2" in g.inner_text("#sn")); g.click("#pp"); g.click("#prev"); ok("story pause and back", "Scene 1" in g.inner_text("#sn") and g.inner_text("#pp") == "Play")
    g.locator("[data-k='4']").click(); ok("storyboard jump", "shield" in g.inner_text("#st")); g.click("#pp"); g.wait_for_timeout(9000); ok("story plays on by itself", "Scene 6" in g.inner_text("#sn")); shot("how")
    ok("brand logos load", g.evaluate("[...document.querySelectorAll('header img, footer img')].filter(i => i.offsetWidth).every(i => i.naturalWidth > 0)"))
    go("model"); ok("metrics page", "New attack types found" in g.inner_text("main")); shot("model")
    go("about"); g.click("#try"); g.locator("#out", has_text="verdict").wait_for(); ok("live API call", True); shot("about")
    g.set_viewport_size(dict(width=375, height=740))
    for h in ("monitor", "how", "attacks", "analyze", "agent", "prevention", "model", "about"):
        go(h); g.wait_for_timeout(150); w = g.evaluate("document.documentElement.scrollWidth"); ok(f"phone layout: {h}", w <= 375, str(w))
        if h == "monitor": shot("phone")
    ok("no browser errors", not errs, str(errs)); print(f"\n{len(done)} browser checks passed"); b.close()
