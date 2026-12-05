# End-to-end test of step 3: inventory + search, live metrics, file sessions.
# The agent is built with the dev-shell feature (file sessions as the agent's
# own user, no credential check) and never touches the local Kyber install.
#
# usage: uv run --with websockets scripts/e2e_step3.py <repo root> <empty work dir>
import asyncio, base64, hashlib, json, os, shutil, ssl, subprocess, sys, time, urllib.request

import websockets

ROOT, WORK = sys.argv[1], os.path.abspath(sys.argv[2])
EXE = ".exe" if os.name == "nt" else ""
SERVER = os.path.join(ROOT, "target", "debug", "cc-server" + EXE)
AGENT = os.environ.get("AGENT_BIN") or os.path.join(ROOT, "target", "devshell", "debug", "cc-agent" + EXE)
# With a release-like agent (no dev-shell): only check that a wrong OS password is refused.
EXPECT_REFUSE = bool(os.environ.get("EXPECT_REFUSE"))
PORT = 18445
URL = f"https://127.0.0.1:{PORT}"
WSS = f"wss://127.0.0.1:{PORT}"
CFG = os.path.join(WORK, "cc-server.toml")
env = dict(os.environ, CC_SERVER_CONFIG=CFG, CC_PASSWORD="operator-pass-1")
fwd = lambda p: p.replace("\\", "/")

shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(WORK)
with open(CFG, "w") as f:
    f.write(f'listen = "127.0.0.1:{PORT}"\ndata_dir = "{fwd(os.path.join(WORK, "data"))}"\npublic_names = []\n')

def cli(*args):
    return subprocess.run([SERVER, *args], env=env, check=True, capture_output=True, text=True).stdout

cli("init"); cli("user-add", "alice"); token = cli("token-create").strip()
procs = [subprocess.Popen([SERVER, "serve"], env=env, stdout=open(os.path.join(WORK, "server.log"), "w"), stderr=subprocess.STDOUT)]
time.sleep(1.5)
ctx = ssl.create_default_context(cafile=os.path.join(WORK, "data", "pki", "ca.pem"))

def req(method, path, body=None, tok=None):
    r = urllib.request.Request(URL + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})})
    try:
        with urllib.request.urlopen(r, context=ctx) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, (json.loads(raw) if raw else None)

results = []
def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{str(detail)[:300]}]" if detail and not cond else ""))

async def metrics_test(mid, op):
    async with websockets.connect(f"{WSS}/api/machines/{mid}/metrics", ssl=ctx) as ws:
        await ws.send(json.dumps({"type": "auth", "token": "bad"}))
        msg = json.loads(await ws.recv())
        check("metrics: bad token refused", msg["type"] == "closed" and msg["error"])
    async with websockets.connect(f"{WSS}/api/machines/{mid}/metrics", ssl=ctx) as ws:
        await ws.send(json.dumps({"type": "auth", "token": op}))
        samples = []
        t0 = time.time()
        while len(samples) < 2 and time.time() - t0 < 15:
            m = json.loads(await asyncio.wait_for(ws.recv(), 15))
            if m["type"] == "metrics":
                samples.append(m)
        check("metrics: live samples arrive", len(samples) == 2, samples)
        if samples:
            s = samples[-1]
            check("metrics: plausible values", s["mem_total"] > 0 and 0 <= s["cpu"] <= 100 and s["cpu_per_core"] and s["processes"] > 0 and s["disks"], s)

class Files:
    def __init__(self, ws):
        self.ws, self.next_id = ws, 0
    async def call(self, op, **args):
        self.next_id += 1
        await self.ws.send(json.dumps({"type": "request", "id": self.next_id, "op": op, **args}))
        while True:
            m = json.loads(await asyncio.wait_for(self.ws.recv(), 30))
            if m["type"] == "reply" and m["id"] == self.next_id:
                return m
            if m["type"] == "closed":
                raise RuntimeError(m)

async def files_test(mid, op):
    creds = {"username": "devuser", "password": "x"}
    async with websockets.connect(f"{WSS}/api/machines/{mid}/files", ssl=ctx) as ws:
        await ws.send(json.dumps({"type": "auth", "token": "bad", "credentials": creds}))
        msg = json.loads(await ws.recv())
        check("files: bad token refused", msg["type"] == "closed" and msg["error"])
    if EXPECT_REFUSE:
        async with websockets.connect(f"{WSS}/api/machines/{mid}/files", ssl=ctx) as ws:
            creds = {"username": os.environ.get("USERNAME") or os.environ.get("USER") or "nobody", "password": "definitely-wrong-password"}
            await ws.send(json.dumps({"type": "auth", "token": op, "credentials": creds}))
            msg = json.loads(await asyncio.wait_for(ws.recv(), 30))
            check("files: wrong OS password refused", msg["type"] == "closed" and msg["error"], msg)
        return
    async with websockets.connect(f"{WSS}/api/machines/{mid}/files", ssl=ctx, max_size=8 << 20) as ws:
        await ws.send(json.dumps({"type": "auth", "token": op, "credentials": creds}))
        check("files: session opened", json.loads(await ws.recv())["type"] == "opened")
        f = Files(ws)
        home = await f.call("home")
        check("files: home + roots", home["reply"] == "home" and home["home"] and home["roots"], home)
        base = os.path.join(WORK, "files")
        r = await f.call("mkdir", path=base)
        check("files: mkdir", r["reply"] == "done", r)
        r = await f.call("list", path="relative/path")
        check("files: relative paths refused", r["reply"] == "error", r)

        payload = os.urandom(2_500_000)
        path = os.path.join(base, "upload.bin")
        ok = True
        for off in range(0, len(payload), 1 << 20):
            chunk = payload[off:off + (1 << 20)]
            r = await f.call("write", path=path, offset=off, data=base64.b64encode(chunk).decode(), create=off == 0)
            ok = ok and r["reply"] == "done"
        check("files: upload 2.5 MB in 1 MiB chunks", ok and open(path, "rb").read() == payload)
        r = await f.call("write", path=path, offset=0, data="", create=True)
        check("files: create refuses to overwrite", r["reply"] == "error", r)

        got, off = b"", 0
        while True:
            r = await f.call("read", path=path, offset=off, len=1 << 20)
            if r["reply"] != "data":
                break
            data = base64.b64decode(r["data"])
            got += data
            off += len(data)
            if r["eof"]:
                break
        check("files: download matches (sha256)", hashlib.sha256(got).digest() == hashlib.sha256(payload).digest())

        r = await f.call("list", path=base)
        check("files: list shows the file and size", r["reply"] == "list" and [(e["name"], e["size"], e["kind"]) for e in r["entries"]] == [("upload.bin", len(payload), "file")], r)
        r = await f.call("rename", **{"from": path, "to": os.path.join(base, "renamed.bin")})
        r2 = await f.call("stat", path=os.path.join(base, "renamed.bin"))
        check("files: rename + stat", r["reply"] == "done" and r2["reply"] == "stat" and r2["entry"]["size"] == len(payload), (r, r2))
        r = await f.call("remove", path=base)
        check("files: non-recursive remove of a full dir fails", r["reply"] == "error", r)
        r = await f.call("remove", path=base, recursive=True)
        check("files: recursive remove", r["reply"] == "done" and not os.path.exists(base), r)

try:
    agent_dir = os.path.join(WORK, "agent")
    subprocess.run([AGENT, "--dir", agent_dir, "enroll", "--server", URL, "--token", token], check=True, capture_output=True)
    with open(os.path.join(agent_dir, "state.toml"), "a") as f:
        f.write('kyber_config = "no-such-dir/kyber_config.toml"' + chr(10))
    procs.append(subprocess.Popen([AGENT, "--dir", agent_dir, "run"], stdout=open(os.path.join(WORK, "agent.log"), "w"), stderr=subprocess.STDOUT))
    op = req("POST", "/api/login", {"username": "alice", "password": "operator-pass-1"})[1]["token"]

    # --- inventory + search ---
    inv, mid, deadline = None, None, time.time() + 60
    while time.time() < deadline:
        _, ms = req("GET", "/api/machines", tok=op)
        if ms:
            mid = ms[0]["id"]
            st, r = req("GET", f"/api/machines/{mid}/inventory", tok=op)
            if st == 200 and r["inventory"]:
                inv = r["inventory"]
                break
        time.sleep(1)
    check("inventory stored", inv is not None)
    if inv is None:
        raise SystemExit(1)
    check("inventory: hardware + OS", inv["hostname"] and inv["cpu_cores"] > 0 and inv["mem_total"] > 0 and inv["os_name"] and inv["disks"], {k: inv[k] for k in ("hostname", "os_name", "cpu_cores")})
    check("inventory: network interfaces", any(i["addrs"] for i in inv["interfaces"]), inv["interfaces"][:3])
    check("inventory: installed software", len(inv["software"]) > 5, len(inv["software"]))
    sw = next(s["name"] for s in inv["software"] if s["name"].isascii() and len(s["name"]) > 4)
    st, hits = req("GET", "/api/machines?q=" + urllib.parse.quote(sw.lower()), tok=op)
    check(f"search by software ({sw!r})", st == 200 and [m["id"] for m in hits] == [mid], hits)
    st, hits = req("GET", "/api/machines?q=" + urllib.parse.quote(inv["hostname"] + " zz-no-such-word"), tok=op)
    check("search: all words must match", st == 200 and hits == [], hits)
    st, _ = req("GET", f"/api/machines/{mid}/inventory")
    check("inventory needs login", st == 401)

    # --- tags ---
    st, r = req("PUT", f"/api/machines/{mid}/tags", {"tags": [" Prod ", "prod", "Paris", ""]}, tok=op)
    check("tags: set + normalized", st == 200 and r["tags"] == ["Prod", "Paris"], r)
    st, r = req("PUT", f"/api/machines/{mid}/tags", {"tags": ["a,b"]}, tok=op)
    check("tags: invalid tag refused", st == 400, r)
    _, ms = req("GET", "/api/machines", tok=op)
    check("tags: listed on the machine", ms[0]["tags"] == ["Paris", "Prod"], ms[0].get("tags"))
    check("tags: filter (case-insensitive, all must match)",
          len(req("GET", "/api/machines?tags=prod,PARIS", tok=op)[1]) == 1 and req("GET", "/api/machines?tags=prod,lyon", tok=op)[1] == [])
    me = "windows" if os.name == "nt" else ("macos" if sys.platform == "darwin" else "linux")
    other = "linux" if me != "linux" else "windows"
    check("filters: os / online / desktop",
          len(req("GET", f"/api/machines?os={me}&online=true", tok=op)[1]) == 1
          and req("GET", f"/api/machines?os={other}", tok=op)[1] == []
          and req("GET", "/api/machines?online=false", tok=op)[1] == []
          and len(req("GET", "/api/machines?desktop=" + ms[0]["status"]["desktop"]["state"], tok=op)[1]) == 1)
    check("filters: bad values refused", req("GET", "/api/machines?os=beos", tok=op)[0] == 400 and req("GET", "/api/machines?desktop=x", tok=op)[0] == 400)
    check("tags: found by search", len(req("GET", "/api/machines?q=paris", tok=op)[1]) == 1)
    st, r = req("POST", "/api/tags/kiosk", {"add": [mid, "00000000-0000-0000-0000-000000000000"]}, tok=op)
    check("tags: bulk add skips unknown machines", st == 200 and r["changed"] == 1, r)
    st, r = req("GET", "/api/tags", tok=op)
    check("tags: counts", r == [{"tag": "kiosk", "machines": 1}, {"tag": "Paris", "machines": 1}, {"tag": "Prod", "machines": 1}], r)
    st, r = req("POST", "/api/tags/KIOSK", {"remove": [mid]}, tok=op)
    check("tags: bulk remove (case-insensitive)", st == 200 and r["changed"] == 1, r)
    check("tags: need login", req("GET", "/api/tags")[0] == 401)

    asyncio.run(metrics_test(mid, op))
    asyncio.run(files_test(mid, op))
finally:
    for p in procs:
        p.terminate()

log = open(os.path.join(WORK, "server.log")).read()
check("audit: file operations", EXPECT_REFUSE or all(a in log for a in ("tags.set", "tags.bulk", "files.open", "files.write", "files.read", "files.rename", "files.remove", "files.close")))
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
