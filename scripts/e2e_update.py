# End-to-end test of agent self-update (Windows, foreground agent).
#
# Needs: the release signing secret key (MINISIGN_KEY=<path>) and `minisign` in
# PATH, plus two agent builds:
#   cargo build -p cc-server
#   cargo build -p cc-agent --features dev-shell,dev-kyber --target-dir target/devshell
#   CC_AGENT_VERSION=0.1.1-test cargo build -p cc-agent --features dev-shell,dev-kyber --target-dir target/update-test
# usage: uv run --with psutil scripts/e2e_update.py <repo root> <empty work dir>
import hashlib, json, os, re, shutil, ssl, subprocess, sys, time, urllib.request

import psutil

ROOT, WORK = sys.argv[1], os.path.abspath(sys.argv[2])
KEY = os.environ["MINISIGN_KEY"]
TARGET = "x86_64-pc-windows-msvc"
NEW_VERSION = "0.1.1-test"
SERVER = os.path.join(ROOT, "target", "debug", "cc-server.exe")
OLD = os.path.join(ROOT, "target", "devshell", "debug", "cc-agent.exe")
NEW = os.path.join(ROOT, "target", "update-test", "debug", "cc-agent.exe")
PORT = 18447
URL = f"https://127.0.0.1:{PORT}"
CFG = os.path.join(WORK, "cc-server.toml")
env = dict(os.environ, CC_SERVER_CONFIG=CFG, CC_PASSWORD="operator-pass-1")
fwd = lambda p: p.replace("\\", "/")

shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(os.path.join(WORK, "bin"))
agent_exe = os.path.join(WORK, "bin", "cc-agent.exe")
shutil.copy(OLD, agent_exe)
with open(CFG, "w") as f:
    f.write(f'listen = "127.0.0.1:{PORT}"\ndata_dir = "{fwd(os.path.join(WORK, "data"))}"\npublic_names = []\n')

results = []
def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{str(detail)[:400]}]" if detail and not cond else ""))

def cli(*args, check_=True):
    return subprocess.run([SERVER, *args], env=env, check=check_, capture_output=True, text=True)

def sign_release(dirname, data, comment):
    d = os.path.join(WORK, dirname)
    os.makedirs(d)
    name = os.path.join(d, f"update-{TARGET}.bin")
    open(name, "wb").write(data)
    subprocess.run(["minisign", "-S", "-s", KEY, "-m", name, "-t", comment], check=True, capture_output=True)
    return d

new_bytes = open(NEW, "rb").read()
good = sign_release("release", new_bytes, f"cc-agent {NEW_VERSION} {TARGET}")
tampered = sign_release("tampered", new_bytes, f"cc-agent {NEW_VERSION} {TARGET}")
with open(os.path.join(tampered, f"update-{TARGET}.bin"), "r+b") as f:
    f.seek(1000); f.write(b"\x00\x01\x02")
wrong_target = sign_release("wrong-target", new_bytes, f"cc-agent {NEW_VERSION} x86_64-unknown-linux-gnu")

cli("init"); cli("user-add", "alice"); token = cli("token-create").stdout.strip()

r = cli("agent-fetch", NEW_VERSION, "--from", tampered, "--yes", check_=False)
check("pinning a tampered release is refused", r.returncode != 0 and "signature" in r.stderr, r.stderr[-300:])
r = cli("agent-fetch", NEW_VERSION, "--from", wrong_target, "--yes", check_=False)
check("a release signed for another target is refused", r.returncode != 0, r.stderr[-300:])
r = cli("agent-fetch", NEW_VERSION, "--from", good, "--yes", check_=False)
check("pinning the signed release (audited)", r.returncode == 0 and "pinned" in r.stdout and "agent.pin" in r.stderr, r.stderr[-300:] + r.stdout)

srv = subprocess.Popen([SERVER, "serve"], env=env, stdout=open(os.path.join(WORK, "server.log"), "w"), stderr=subprocess.STDOUT)
time.sleep(1.5)
ctx = ssl.create_default_context(cafile=os.path.join(WORK, "data", "pki", "ca.pem"))

def req(method, path, body=None, tok=None):
    rq = urllib.request.Request(URL + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})})
    with urllib.request.urlopen(rq, context=ctx) as resp:
        return json.loads(resp.read() or b"null")

def agents():
    return [p for p in psutil.process_iter(["exe"]) if (p.info["exe"] or "").lower() == agent_exe.lower()]

try:
    agent_dir = os.path.join(WORK, "agent")
    subprocess.run([agent_exe, "--dir", agent_dir, "enroll", "--server", URL, "--token", token], check=True, capture_output=True)
    with open(os.path.join(agent_dir, "state.toml"), "a") as f:
        f.write('kyber_config = "no-such-dir/kyber_config.toml"' + chr(10))
    subprocess.Popen([agent_exe, "--dir", agent_dir, "run"], stdout=open(os.path.join(WORK, "agent.log"), "w"), stderr=subprocess.STDOUT)
    op = req("POST", "/api/login", {"username": "alice", "password": "operator-pass-1"})["token"]

    versions, deadline = [], time.time() + 90
    while time.time() < deadline:
        ms = req("GET", "/api/machines", tok=op)
        if ms and ms[0]["online"]:
            v = ms[0]["info"]["agent_version"]
            if not versions or versions[-1] != v:
                versions.append(v)
            if v == NEW_VERSION:
                break
        time.sleep(0.5)
    check("agent reconnects running the new version", versions and versions[-1] == NEW_VERSION, versions)
    check("the new version reports its target", ms[0]["info"]["target"] == TARGET, ms[0]["info"])
    check("binary on disk is the signed file", hashlib.sha256(open(agent_exe, "rb").read()).digest() == hashlib.sha256(new_bytes).digest())
    time.sleep(1)
    running = agents()
    check("exactly one agent process runs", len(running) == 1, [p.pid for p in running])
    time.sleep(62)  # the next update check must not offer it again
finally:
    for p in agents():
        p.kill()
    srv.terminate()

log = re.sub(r"\x1b\[[0-9;]*m", "", open(os.path.join(WORK, "server.log")).read())
check("audit: exactly one agent.update (no retry loop)", log.count('action="agent.update"') == 1, log.count('action="agent.update"'))
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
