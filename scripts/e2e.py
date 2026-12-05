# End-to-end test: server + agent (dev-shell build) + operator API + terminal.
# usage: uv run --with websockets e2e.py <repo root> <work dir>
import asyncio, base64, json, os, shutil, ssl, subprocess, sys, time, urllib.request
import websockets

ROOT, WORK = sys.argv[1], sys.argv[2]
SERVER = os.path.join(ROOT, "target", "debug", "cc-server.exe")
AGENT = os.environ.get("AGENT_BIN") or os.path.join(ROOT, "target", "devshell", "debug", "cc-agent.exe")
URL = "https://127.0.0.1:18443"
CFG = os.path.join(WORK, "cc-server.toml")
env = dict(os.environ, CC_SERVER_CONFIG=CFG, CC_PASSWORD="operator-pass-1")

shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(WORK)
with open(CFG, "w") as f:
    f.write(f'listen = "127.0.0.1:18443"\ndata_dir = "{os.path.join(WORK, "data").replace(chr(92), "/")}"\npublic_names = []\n')

def cli(*args):
    return subprocess.run([SERVER, *args], env=env, check=True, capture_output=True, text=True).stdout

print(cli("init").strip().splitlines()[-2])
cli("user-add", "alice")
token = cli("token-create").strip()
print("token:", token[:12] + "...")

srv = subprocess.Popen([SERVER, "serve"], env=env, stdout=open(os.path.join(WORK, "server.log"), "w"), stderr=subprocess.STDOUT)
time.sleep(1.5)
ctx = ssl.create_default_context(cafile=os.path.join(WORK, "data", "pki", "ca.pem"))
agent_dir = os.path.join(WORK, "agent")
procs = [srv]

def api(method, path, body=None, tok=None):
    req = urllib.request.Request(URL + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})})
    try:
        with urllib.request.urlopen(req, context=ctx) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")

results = []
def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)

try:
    # bad token rejected, good token accepted, token is single-use
    bad = subprocess.run([AGENT, "--dir", agent_dir + "-bad", "enroll", "--server", URL, "--token", token[:-8] + "00000000"], capture_output=True, text=True)
    check("enroll with wrong CA fingerprint fails", bad.returncode != 0 and "pinned" in (bad.stderr + bad.stdout))
    ok = subprocess.run([AGENT, "--dir", agent_dir, "enroll", "--server", URL, "--token", token], capture_output=True, text=True)
    check("enroll succeeds", ok.returncode == 0)
    # Never let the test agent find (and configure) the machine's real Kyber install.
    with open(os.path.join(agent_dir, "state.toml"), "a") as f:
        f.write('kyber_config = "no-such-dir/kyber_config.toml"' + chr(10))
    again = subprocess.run([AGENT, "--dir", agent_dir + "-2", "enroll", "--server", URL, "--token", token], capture_output=True, text=True)
    check("token cannot be reused", again.returncode != 0 and "rejected" in (again.stderr + again.stdout))

    agent = subprocess.Popen([AGENT, "--dir", agent_dir, "run"], stdout=open(os.path.join(WORK, "agent.log"), "w"), stderr=subprocess.STDOUT)
    procs.append(agent)
    time.sleep(2.5)

    st, _ = api("GET", "/api/machines")
    check("machines requires login", st == 401)
    st, _ = api("POST", "/api/login", {"username": "alice", "password": "nope"})
    check("wrong password rejected", st == 401)
    st, login = api("POST", "/api/login", {"username": "alice", "password": "operator-pass-1"})
    check("login works", st == 200 and login.get("token"))
    tok = login["token"]
    st, machines = api("GET", "/api/machines", tok=tok)
    check("one machine, online, with status", st == 200 and len(machines) == 1 and machines[0]["online"] and machines[0]["status"])
    check("Kyber ignored (test config path)", machines[0]["status"]["kyber"] is None)
    m = machines[0]
    print("  machine:", m["info"]["hostname"], m["status"]["desktop"], m["status"]["kyber"])

    async def term(token_for_ws):
        async with websockets.connect(f"wss://127.0.0.1:18443/api/machines/{m['id']}/shell", ssl=ctx) as ws:
            await ws.send(json.dumps({"type": "auth", "token": token_for_ws, "cols": 100, "rows": 30,
                                      "credentials": {"username": "satcom", "password": "x"}}))
            first = json.loads(await asyncio.wait_for(ws.recv(), 15))
            if first["type"] != "opened":
                return first, ""
            await ws.send(json.dumps({"type": "resize", "cols": 120, "rows": 40}))
            await ws.send(json.dumps({"type": "input", "data": base64.b64encode(b'echo ("cc-" + 6*7)\r').decode()}))
            out, deadline = b"", time.time() + 20
            while b"cc-42" not in out and time.time() < deadline:
                msg = json.loads(await asyncio.wait_for(ws.recv(), 20))
                if msg["type"] == "output":
                    out += base64.b64decode(msg["data"])
                elif msg["type"] == "exit":
                    break
            await ws.send(json.dumps({"type": "input", "data": base64.b64encode(b"exit\r").decode()}))
            last = None
            try:
                while True:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), 15))
                    if msg["type"] == "exit":
                        last = msg
                        break
            except Exception as e:
                last = repr(e)
            return first, out.decode(errors="replace"), last

    r = asyncio.run(term("not-a-token"))
    check("terminal rejects bad operator token", r[0]["type"] == "exit" and "login" in r[0]["error"])
    if os.environ.get("EXPECT_REFUSE"):
        first = asyncio.run(term(tok))[0]
        print("  refused with:", first)
        check("wrong OS password refused", first["type"] == "exit" and "wrong username or password" in (first.get("error") or ""))
        raise SystemExit(0 if all(ok for _, ok in results) else 1)
    first, out, last = asyncio.run(term(tok))
    check("shell opens", first["type"] == "opened")
    check("shell runs commands (powershell computed 6*7)", "cc-42" in out)
    check("shell exit is reported", isinstance(last, dict) and last["type"] == "exit")
    print("  exit:", last)
finally:
    for p in procs:
        p.terminate()

with open(os.path.join(WORK, "server.log")) as f:
    audit = [l.strip() for l in f if "audit" in l]
check("audit records written", any("shell.open" in l for l in audit) and any("shell.close" in l for l in audit))
print(f"\n{sum(ok for _, ok in results)}/{len(results)} passed")
sys.exit(0 if all(ok for _, ok in results) else 1)
