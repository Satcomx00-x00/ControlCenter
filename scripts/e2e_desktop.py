# End-to-end test of step 2: Kyber setup by the agent (on a COPY of the Kyber
# config, agent built with the dev-kyber feature: no trust store / service
# changes), OIDC provider, desktop connect, token refresh and logout.
#
# usage: uv run --with websockets --with pyjwt --with cryptography scripts/e2e_desktop.py <repo root> <empty work dir> [kyber_config.toml to copy]
import base64, json, os, shutil, ssl, subprocess, sys, time, tomllib, urllib.request

import jwt

ROOT, WORK = sys.argv[1], sys.argv[2]
SRC_CONFIG = sys.argv[3] if len(sys.argv) > 3 else r"C:\Program Files\Kyber\kyber_config.toml"
EXE = ".exe" if os.name == "nt" else ""
SERVER = os.path.join(ROOT, "target", "debug", "cc-server" + EXE)
AGENT = os.path.join(ROOT, "target", "devshell", "debug", "cc-agent" + EXE)
PORT = 18444
URL = f"https://127.0.0.1:{PORT}"
CFG = os.path.join(WORK, "cc-server.toml")
env = dict(os.environ, CC_SERVER_CONFIG=CFG, CC_PASSWORD="operator-pass-1")

shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(os.path.join(WORK, "kyber"))
kyber_cfg = os.path.join(WORK, "kyber", "kyber_config.toml")
shutil.copy(SRC_CONFIG, kyber_cfg)
original_lines = open(kyber_cfg, encoding="utf-8").read().splitlines()
fwd = lambda p: p.replace("\\", "/")
with open(CFG, "w") as f:
    f.write(f'listen = "127.0.0.1:{PORT}"\ndata_dir = "{fwd(os.path.join(WORK, "data"))}"\n'
            f'public_names = []\nexternal_url = "{URL}"\n')

def cli(*args):
    return subprocess.run([SERVER, *args], env=env, check=True, capture_output=True, text=True).stdout

cli("init"); cli("user-add", "alice"); token = cli("token-create").strip()
srv = subprocess.Popen([SERVER, "serve"], env=env, stdout=open(os.path.join(WORK, "server.log"), "w"), stderr=subprocess.STDOUT)
procs = [srv]
time.sleep(1.5)
ca_path = os.path.join(WORK, "data", "pki", "ca.pem")
ctx = ssl.create_default_context(cafile=ca_path)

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
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))

try:
    agent_dir = os.path.join(WORK, "agent")
    subprocess.run([AGENT, "--dir", agent_dir, "enroll", "--server", URL, "--token", token], check=True, capture_output=True)
    # Point the agent at the config copy.
    with open(os.path.join(agent_dir, "state.toml"), "a") as f:
        f.write(f'kyber_config = "{fwd(kyber_cfg)}"\nkyber_service = "cc-test-no-such-service"\n')
    agent = subprocess.Popen([AGENT, "--dir", agent_dir, "run"], stdout=open(os.path.join(WORK, "agent.log"), "w"), stderr=subprocess.STDOUT)
    procs.append(agent)

    # --- OIDC provider ---
    st, disc = req("GET", "/.well-known/openid-configuration")
    check("discovery document", st == 200 and disc["issuer"] == URL and disc["jwks_uri"] == URL + "/oidc/jwks")
    st, jwks = req("GET", "/oidc/jwks")
    check("JWKS has one RS256 key", st == 200 and len(jwks["keys"]) == 1 and jwks["keys"][0]["alg"] == "RS256")

    st, login = req("POST", "/api/login", {"username": "alice", "password": "operator-pass-1"})
    op = login["token"]

    # --- agent configures Kyber (on the copy) ---
    machine, deadline = None, time.time() + 30
    while time.time() < deadline:
        _, ms = req("GET", "/api/machines", tok=op)
        k = ms[0].get("status", {}) and (ms[0]["status"] or {}).get("kyber") if ms else None
        if k and (k.get("managed") or k.get("setup_error")):
            machine = ms[0]
            break
        time.sleep(1)
    k = machine and machine["status"]["kyber"]
    check("agent reports Kyber as managed", k and k.get("managed"), json.dumps(k))
    if not (k and k.get("managed")):
        raise SystemExit(1)
    host = k["public_host"]
    check("managed names = the machine's address", k["managed"]["names"] == [host], k["managed"])

    edited = open(kyber_cfg, encoding="utf-8").read()
    doc = tomllib.loads(edited)
    oidc = doc["kycontroller"]["auth"]["oidc"]
    check("config: OIDC issuer/audience set", oidc["enabled"] and oidc["issuer"] == URL and oidc["audience"] == f"cc-machine-{machine['id']}")
    check("config: original lines all kept", all(l in edited for l in original_lines))
    check("config: backup written", os.path.exists(kyber_cfg + ".cc-backup"))
    cert_path = doc["kycontroller"]["tls_cert"]
    out = subprocess.run(["openssl", "verify", "-CAfile", ca_path, cert_path], capture_output=True, text=True)
    check("controller cert verifies against the CA", out.returncode == 0, out.stdout + out.stderr)
    out = subprocess.run(["openssl", "x509", "-in", cert_path, "-noout", "-ext", "subjectAltName"], capture_output=True, text=True)
    check("controller cert covers the machine's IP", f"IP Address:{host}" in out.stdout, out.stdout)
    out = subprocess.run(["openssl", "x509", "-in", ca_path, "-noout", "-ext", "nameConstraints"], capture_output=True, text=True)
    check("CA is name-constrained", "Permitted" in out.stdout and "100.64.0.0/255.192.0.0" in out.stdout, out.stdout)

    # --- connect ---
    mid = machine["id"]
    st, shell = req("POST", f"/api/machines/{mid}/connect", {"mode": "shell"}, tok=op)
    check("connect(shell) -> shell path", st == 200 and shell["mode"] == "shell")
    st, d = req("POST", f"/api/machines/{mid}/connect", {"mode": "auto"}, tok=op)
    check("connect(auto) -> desktop", st == 200 and d["mode"] == "desktop", d)
    url = d["url"]
    check("URL targets the controller web client", url.startswith(f"https://{host}:{k['port']}/webclient/#kyber="), url[:80])
    frag = url.split("#kyber=", 1)[1]
    env_ = json.loads(base64.urlsafe_b64decode(frag + "=" * (-len(frag) % 4)))
    check("envelope has refresh material", env_["v"] == 1 and env_["kyhub_machine_id"] == mid and env_["kyhub_url"] == URL + "/kyhub")

    key = jwt.PyJWK(jwks["keys"][0])
    claims = jwt.decode(env_["token"], key, algorithms=["RS256"], audience=f"cc-machine-{mid}", issuer=URL)
    check("token verifies with JWKS (iss, aud, exp)", claims["sub"] == "alice" and claims["exp"] - time.time() <= 300)
    try:
        jwt.decode(env_["token"], key, algorithms=["RS256"], audience="cc-machine-other", issuer=URL)
        check("token rejected for another machine", False)
    except jwt.InvalidAudienceError:
        check("token rejected for another machine", True)

    # --- refresh (kyhub-compatible) ---
    st, r1 = req("POST", f"/kyhub/machines/{mid}:refresh-connection", {"refresh_token": env_["refresh_token"]})
    check("refresh returns a new token", st == 200 and r1["auth_token"] != env_["token"] and r1["auth_token_expires_at"].endswith("Z"))
    st, _ = req("POST", f"/kyhub/machines/{mid}:refresh-connection", {"refresh_token": env_["refresh_token"]})
    check("old refresh token is rotated out", st == 401)
    st, _ = req("POST", f"/kyhub/machines/00000000-0000-0000-0000-000000000000:refresh-connection", {"refresh_token": r1["auth_refresh_token"]})
    check("refresh token bound to its machine", st == 401)
    st, _ = req("POST", "/api/logout", {}, tok=op)
    st2, _ = req("POST", f"/kyhub/machines/{mid}:refresh-connection", {"refresh_token": r1["auth_refresh_token"]})
    check("logout ends desktop sessions", st == 204 and st2 == 401)

    # --- Kyber install (Windows): pinned installer, verified download ---
    st, r = req("POST", f"/api/machines/{mid}/kyber/install", {}, tok=op)
    check("install refused while Kyber is present", st == 409, r)
    # Second agent without Kyber (dev-kyber: downloads + verifies, never runs it).
    op = req("POST", "/api/login", {"username": "alice", "password": "operator-pass-1"})[1]["token"]
    token2 = cli("token-create").strip()
    agent2_dir = os.path.join(WORK, "agent2")
    subprocess.run([AGENT, "--dir", agent2_dir, "enroll", "--server", URL, "--token", token2], check=True, capture_output=True)
    with open(os.path.join(agent2_dir, "state.toml"), "a") as f:
        f.write('kyber_config = "no-such-dir/kyber_config.toml"' + chr(10))
    agent2 = subprocess.Popen([AGENT, "--dir", agent2_dir, "run"], stdout=open(os.path.join(WORK, "agent2.log"), "w"), stderr=subprocess.STDOUT)
    procs.append(agent2)
    time.sleep(3)
    _, ms = req("GET", "/api/machines", tok=op)
    m2 = next(m for m in ms if m["id"] != mid)
    st, r = req("POST", f"/api/machines/{m2['id']}/kyber/install", {}, tok=op)
    check("install refused without a pinned installer", st == 409 and "kyber-fetch" in (r or {}).get("error", ""), r)
    fake = os.path.join(WORK, "fake-installer.exe")
    with open(fake, "wb") as f:
        f.write(os.urandom(3_000_000))
    out = cli("kyber-fetch", "--version", "0.0.0-test", "--file", fake, "--yes")
    import hashlib
    check("kyber-fetch pins the file with its SHA-256", hashlib.sha256(open(fake, "rb").read()).hexdigest() in out, out)
    st, r = req("POST", f"/api/machines/{m2['id']}/kyber/install", {}, tok=op)
    check("install accepted", st == 202, r)
    state, deadline = None, time.time() + 30
    while time.time() < deadline:
        _, ms = req("GET", "/api/machines", tok=op)
        state = next(m for m in ms if m["id"] == m2["id"])["status"].get("kyber_install")
        if state and "failed" in state:
            break
        time.sleep(0.5)
    check("agent downloaded and verified the installer", state and "downloaded and verified" in state, state)
    check("installer file removed from the agent dir", not os.path.exists(os.path.join(agent2_dir, "kyber-installer.exe")))
finally:
    for p in procs:
        p.terminate()

log = open(os.path.join(WORK, "server.log")).read()
check("audit: kyber.cert and desktop.open", "kyber.cert" in log and "desktop.open" in log)
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
