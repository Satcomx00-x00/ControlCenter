# Browser test of the embedded web UI (Chromium via Playwright).
# Needs a running cc-server with operator alice/operator-pass-1 and one online
# agent built with the dev-shell feature (any OS password is accepted), on the
# same machine as this script (the file checks look at the local disk).
#
# usage: uv run --with playwright scripts/e2e_ui.py https://127.0.0.1:18460 <empty work dir>
#        (once: uv run --with playwright python -m playwright install chromium)
import base64, json, os, re, sys, time
from playwright.sync_api import sync_playwright, expect

BASE, WORK = sys.argv[1].rstrip("/"), os.path.abspath(sys.argv[2])
os.makedirs(WORK, exist_ok=True)
res = []
def check(name, cond, detail=""):
    res.append(bool(cond)); print(("PASS " if cond else "FAIL ") + name + (f"  [{str(detail)[:300]}]" if not cond and detail != "" else ""), flush=True)

def step(name, fn):
    try:
        fn(); check(name, True)
    except Exception as e:
        check(name, False, repr(e))

with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 860}, accept_downloads=True)
    page = ctx.new_page()
    problems = []
    page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: problems.append(str(e)))
    term_out = []
    def on_ws(ws):
        if "/shell" in ws.url:
            def frame(payload):
                try:
                    m = json.loads(payload)
                    if m.get("type") == "output":
                        term_out.append(base64.b64decode(m["data"]).decode(errors="replace"))
                except Exception:
                    pass
            ws.on("framereceived", frame)
    page.on("websocket", on_ws)
    shot = lambda name: page.screenshot(path=os.path.join(WORK, f"{name}.png"))

    page.goto(BASE + "/")
    step("login page renders", lambda: expect(page.get_by_role("button", name="Sign in")).to_be_visible(timeout=15000))
    shot("1-login")
    page.locator("input[autocomplete=username]").fill("alice")
    page.locator("input[type=password]").fill("wrong-password")
    page.get_by_role("button", name="Sign in").click()
    step("wrong operator password is refused", lambda: expect(page.locator(".error")).to_be_visible(timeout=10000))
    page.locator("input[type=password]").fill("operator-pass-1")
    page.get_by_role("button", name="Sign in").click()
    online_stat = page.locator(".summary > div", has_text="online").locator(".num")
    step("dashboard counts the online machine", lambda: expect(online_stat).to_have_text("1", timeout=15000))
    step("dashboard leads with what needs attention", lambda: expect(page.locator("#attention-title")).to_be_visible(timeout=5000))
    shot("2-dashboard")
    page.locator("a.nav-item", has_text="Machines").click()
    step("machine list", lambda: expect(page.locator("table.machines a.name")).to_have_count(1, timeout=15000))
    host = page.locator("table.machines a.name").first.inner_text()
    step("machine shows online", lambda: expect(page.locator("table.machines .dot.on")).to_have_count(1, timeout=15000))
    shot("2b-machines")

    page.locator("input.search").fill("no-such-machine-xyz")
    step("search filters the list", lambda: expect(page.get_by_text("No machine matches")).to_be_visible(timeout=10000))
    page.locator("input.search").fill("")
    page.get_by_role("button", name="System").click()
    page.locator(".menu .menu-item", has_text="Linux").click()
    step("OS filter (linux) hides a Windows agent", lambda: expect(page.get_by_text("No machine matches")).to_be_visible(timeout=10000))
    page.get_by_role("button", name="Reset").click()
    expect(page.locator("table.machines a.name")).to_have_count(1, timeout=10000)

    page.locator("table.machines a.name").first.click()
    step("machine page", lambda: expect(page.locator("h1", has_text=host)).to_be_visible(timeout=10000))
    step("live metrics arrive", lambda: expect(page.locator(".gauge").first).to_be_visible(timeout=20000))
    tag_input = page.locator(".tags-edit input")
    tag_input.fill("ui-test")
    tag_input.press("Enter")
    step("tag added", lambda: expect(page.locator(".tags-edit .tag", has_text="ui-test")).to_be_visible(timeout=10000))
    time.sleep(2.5)
    shot("3-machine")
    page.locator("button.tab", has_text="Inventory").click()
    step("inventory tab shows software", lambda: expect(page.locator("table.software tbody tr").first).to_be_visible(timeout=20000))
    page.locator("button.tab", has_text="Overview").click()
    machine_url = page.url

    # ----- shell -----
    page.locator(".machine-head").get_by_role("button", name="Shell").click()
    page.locator(".oslogin input").first.fill(os.environ.get("USERNAME") or os.environ.get("USER") or "user")
    page.locator(".oslogin input[type=password]").fill("dev-shell-accepts-anything")
    page.get_by_role("button", name="Connect").click()
    step("terminal opens", lambda: expect(page.locator(".oslogin")).to_have_count(0, timeout=20000))
    time.sleep(2)
    page.locator("textarea.term-input").focus()
    page.keyboard.type('echo ("ui-" + 6*7)')
    page.keyboard.press("Enter")
    printed = lambda: re.search(r"\bui-42\b", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", "".join(term_out)))
    deadline = time.time() + 15
    while time.time() < deadline and not printed():
        page.wait_for_timeout(300)  # sync Playwright only delivers events inside its own calls
    check("typed command runs and prints its result", printed())
    time.sleep(0.5)
    open(os.path.join(WORK, "terminal-output.txt"), "w", encoding="utf8").write("".join(term_out))
    shot("4-shell")
    page.get_by_role("button", name="Disconnect").click()
    step("disconnect ends the session", lambda: expect(page.get_by_role("button", name="Reconnect")).to_be_visible(timeout=10000))

    # ----- files -----
    page.goto(machine_url + "/files")
    page.locator(".oslogin input").first.fill(os.environ.get("USERNAME") or os.environ.get("USER") or "user")
    page.locator(".oslogin input[type=password]").fill("x")
    page.get_by_role("button", name="Connect").click()
    step("file browser opens in home", lambda: expect(page.locator("table.files")).to_be_visible(timeout=20000))
    base = os.path.join(WORK, "files")
    os.makedirs(base, exist_ok=True)
    page.locator(".files-bar .path input").fill(base)
    page.locator(".files-bar .path input").press("Enter")
    step("navigate by path", lambda: expect(page.get_by_text("This folder is empty.")).to_be_visible(timeout=10000))
    page.get_by_role("button", name="New folder").click()
    page.locator("form.action input").fill("made-in-ui")
    page.get_by_role("button", name="OK").click()
    step("new folder created on disk", lambda: expect(page.locator("button.entry", has_text="made-in-ui")).to_be_visible(timeout=10000) or None)
    check("  folder exists", os.path.isdir(os.path.join(base, "made-in-ui")))

    payload = os.urandom(2_600_000)
    src = os.path.join(WORK, "upload.bin")
    open(src, "wb").write(payload)
    page.locator("input[type=file]").set_input_files(src)
    step("upload (3 chunks) appears in the list", lambda: expect(page.locator("button.entry", has_text="upload.bin")).to_be_visible(timeout=30000))
    time.sleep(0.5)
    up = os.path.join(base, "upload.bin")
    check("uploaded file identical on disk", os.path.exists(up) and open(up, "rb").read() == payload)
    with page.expect_download(timeout=30000) as dl:
        page.locator("button.entry", has_text="upload.bin").click()
    got = os.path.join(WORK, "downloaded.bin")
    dl.value.save_as(got)
    check("download identical", open(got, "rb").read() == payload)
    shot("5-files")

    row = page.locator("tr", has=page.locator("button.entry", has_text="upload.bin"))
    row.hover()
    row.get_by_role("button", name="Rename").click()
    page.locator("form.action input").fill("renamed.bin")
    page.get_by_role("button", name="OK").click()
    step("rename", lambda: expect(page.locator("button.entry", has_text="renamed.bin")).to_be_visible(timeout=10000))
    check("  renamed on disk", os.path.exists(os.path.join(base, "renamed.bin")) and not os.path.exists(up))
    row = page.locator("tr", has=page.locator("button.entry", has_text="made-in-ui"))
    row.hover()
    row.get_by_role("button", name="Delete").click()
    page.locator("form.action button.danger").click()
    step("delete", lambda: expect(page.locator("button.entry", has_text="made-in-ui")).to_have_count(0, timeout=10000))
    check("  deleted on disk", not os.path.exists(os.path.join(base, "made-in-ui")))

    # ----- activity, tags, palette, theme -----
    page.locator("a.nav-item", has_text="Activity").click()
    log = page.locator("table.activity")
    step("activity log shows the shell session", lambda: expect(log.get_by_text("Opened a shell").first).to_be_visible(timeout=10000))
    step("activity log shows the deletion", lambda: expect(log.get_by_text("Deleted a file").first).to_be_visible(timeout=10000))
    # This run's folder: created, then deleted (earlier runs used other folders).
    page.locator(".page input[type=search]").fill(os.path.join(base, "made-in-ui"))
    step("activity filter", lambda: expect(page.locator("table.activity tbody tr")).to_have_count(2, timeout=10000))
    shot("6-activity")
    page.locator("a.nav-item", has_text="Tags").click()
    step("tags page lists ui-test", lambda: expect(page.locator("table", has_text="ui-test")).to_be_visible(timeout=10000))
    page.keyboard.press("Control+k")
    page.keyboard.type(host.lower())
    page.keyboard.press("Enter")
    step("command palette opens the machine", lambda: expect(page.locator("h1", has_text=host)).to_be_visible(timeout=10000))
    page.get_by_role("button", name="Toggle theme").click()
    step("theme toggle switches to dark", lambda: expect(page.locator("html.dark")).to_have_count(1, timeout=5000))
    shot("7-dark")
    page.get_by_role("button", name="Toggle theme").click()

    page.goto(BASE + "/machines")
    page.locator(".tagbar .tag", has_text="ui-test").click()
    step("tag filter shows the tagged machine", lambda: expect(page.locator("table.machines a.name")).to_have_count(1, timeout=10000))
    page.locator("button.user-button").click()
    page.get_by_role("button", name="Sign out").click()
    step("sign out returns to login", lambda: expect(page.get_by_role("button", name="Sign in")).to_be_visible(timeout=10000))
    page.goto(BASE + "/")
    step("login does not survive sign out", lambda: expect(page.get_by_role("button", name="Sign in")).to_be_visible(timeout=10000))

    # Expected noise: the 401 of the wrong-password attempt.
    real = [x for x in problems if "401" not in x]
    check("no console errors or CSP violations", not real, real)
    browser.close()

print(f"\n{sum(res)}/{len(res)} passed")
