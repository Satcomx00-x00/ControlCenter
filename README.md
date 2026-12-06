# Control Center

Remote administration for Windows, Linux and macOS, written in Rust, with remote desktop through
[Kyber](https://kyber-27201e.gitlab.io/docs/). See [docs/DESIGN.md](docs/DESIGN.md).

Status: **steps 1 to 5 and the web UI (6a) are done**: the server, the agent, enrollment, remote shells and file browsing as an OS user, Kyber desktop handoff with automatic controller configuration, live metrics, a searchable inventory, tags, signed releases with agent self-update, and a web UI with a built-in terminal and file browser. Next: the Tauri desktop and Android apps.

## Quick start (development)

```sh
# server
cargo run -p cc-server -- -c cc-server.toml init --name 100.64.0.1   # your VPN IP or DNS name
cargo run -p cc-server -- -c cc-server.toml user-add alice
cargo run -p cc-server -- -c cc-server.toml token-create            # prints cc1.<secret>.<fingerprint>
cargo run -p cc-server -- -c cc-server.toml serve                   # https://0.0.0.0:8443

# agent (on the managed machine)
cc-agent status                                                     # what it detects
cc-agent install --server https://100.64.0.1:8443 --token cc1....   # as admin/root: enroll + service
cc-agent --dir ./agent-state enroll --server ... --token ...        # or enroll only, then
cc-agent --dir ./agent-state run                                    # run in the foreground
```

## API (v1)

| Endpoint | |
|---|---|
| `POST /api/login` `{username,password}` | → `{token, expires_at}` |
| `GET /api/machines` (Bearer) | machines with online state, desktop state and Kyber status |
| `GET /api/machines/{id}/shell` (WebSocket) | first message `{"type":"auth","token","cols","rows","credentials":{"username","password"}}`, then `input` / `resize`; the server replies `opened`, `output`, `exit` (data is base64) |
| `POST /api/machines/{id}/connect` `{"mode":"auto"\|"desktop"\|"shell"}` | `{"mode":"desktop","url",...,"native":{...}}` or `{"mode":"shell","ws_path"}` |
| `POST /api/logout` (Bearer) | ends the operator's desktop sessions |
| `POST /kyhub/machines/{id}:refresh-connection` | token refresh, called by Kyber's clients |
| `GET /.well-known/openid-configuration`, `GET /oidc/jwks` | OIDC provider for the Kyber controllers |
| `GET /api/machines?q=words` (Bearer) | machines whose info, status or inventory contain every word |
| `GET /api/machines?tags=a,b&os=linux&online=true&desktop=headless` (Bearer) | filters, all optional and combinable with `q=` |
| `PUT /api/machines/{id}/tags` `{"tags":[...]}` (Bearer) | replaces a machine's tags |
| `GET /api/tags`, `POST /api/tags/{tag}` `{"add":[ids],"remove":[ids]}` (Bearer) | tags in use with counts; bulk tagging |
| `GET /api/machines/{id}/inventory` (Bearer) | latest hardware / OS / software snapshot |
| `GET /api/machines/{id}` (Bearer) | one machine |
| `GET /api/audit?q=&target=&before=&limit=` (Bearer) | audit log, newest first: text filter, one machine (`target` = its id), paging by id (`before`), at most 500 per page |
| `WS /api/machines/{id}/files` | file browser: `{"type":"auth","token","credentials"}`, then `{"type":"request","id","op":"list"\|"read"\|"write"\|...}` |
| `WS /api/machines/{id}/metrics` | live metrics every 2 s: `{"type":"auth","token"}` |
| `POST /api/machines/{id}/kyber/install` (Bearer) | Windows: installs the pinned Kyber installer (`cc-server kyber-fetch` first) |
| `GET /ca.pem` | the server's CA (install it on operator devices) |
| `GET /agent/ws` | agent connection |

## Install

```sh
# agent (any OS); then, as admin/root:
mise use -g "github:Satcomx00-x00/ControlCenter[matching=cc-agent]"
cc-agent install --server https://<server>:8443 --token <cc-server token-create>

# server (Linux): download cc-server-<v>-<target>.tar.gz from the releases page
cc-server init --name <server name or VPN IP>
cc-server agent-fetch <version>     # pin the agent version: connected agents update themselves
```

Every release file has a `.minisig` signature. Check it with
`minisign -Vm <file> -P RWTP2Er4DG1fNJ9deIwZkNgnBMxIRgV+LS64gLZ7kiUBXWYUlOLl7KcM`.

## Web UI

`cc-server` serves the operator UI at its root URL. The UI is a Leptos app (`crates/cc-ui`), built with [trunk](https://trunkrs.dev) and embedded into the server binary at build time:

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk --locked                # or: mise use "github:trunk-rs/trunk"
(cd crates/cc-ui && trunk build --release)  # writes crates/cc-ui/dist
cargo build --release -p cc-server          # embeds dist/ (a placeholder page if it is missing)
```

For UI work, set `ui_dir = "crates/cc-ui/dist"` in the server config and run `trunk watch --release` in `crates/cc-ui`, so the server serves each new build from disk.

## Building release agents

Agents are single self-contained files (see [docs/DESIGN.md](docs/DESIGN.md#agent-binaries-no-dependencies)).
Linux builds use [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) and zig, from any host:

```sh
cargo install cargo-zigbuild
mise exec zig@latest -- cargo zigbuild --release -p cc-agent --target x86_64-unknown-linux-gnu.2.17
mise exec zig@latest -- cargo zigbuild --release -p cc-agent --target x86_64-unknown-linux-musl
cargo build --release -p cc-agent          # Windows (static CRT via .cargo/config.toml) / macOS
```

## Tests

```sh
cargo test --workspace
# end-to-end (Windows): server + agent built with the dev-shell feature + API + terminal
cargo build -p cc-server && cargo build -p cc-agent --features dev-shell --target-dir target/devshell
uv run --with websockets scripts/e2e.py . <empty work dir>
# desktop flow on a copy of the local kyber_config.toml (needs openssl in PATH)
cargo build -p cc-agent --features dev-shell,dev-kyber --target-dir target/devshell
uv run --with websockets --with pyjwt --with cryptography scripts/e2e_desktop.py . <empty work dir>
# agent self-update (needs the release secret key and minisign in PATH; see the script header)
uv run --with psutil scripts/e2e_update.py . <empty work dir>
# web UI in a real browser (Chromium via Playwright), against a running server and dev-shell agent
uv run --with playwright scripts/e2e_ui.py https://127.0.0.1:18460 <empty work dir>
# step 3: inventory + search, live metrics, file sessions (EXPECT_REFUSE=1 AGENT_BIN=<release-like agent>: wrong password refused)
uv run --with websockets scripts/e2e_step3.py . <empty work dir>
```

`dev-shell` skips the OS credential check. On Unix, an agent running as root still switches to the requested user for file sessions. `dev-kyber` skips the trust-store change and the Kyber service restart.
Use them only for local tests, never in a release build.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): free to use, change and share any part of this software for any noncommercial purpose (personal use, research, education, charities, public institutions). Commercial use of any part needs a separate license from the author.
