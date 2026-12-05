# Control Center

Remote administration for Windows, Linux and macOS, written in Rust, with remote desktop through
[Kyber](https://kyber-27201e.gitlab.io/docs/). See [docs/DESIGN.md](docs/DESIGN.md).

Status: **step 1 is done**: the server, the agent, enrollment, and remote shells as an OS user. There is no UI yet.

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
| `GET /ca.pem` | the server's CA |
| `GET /agent/ws` | agent connection |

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
```

`dev-shell` skips the OS credential check. Use it only for local tests, never in a release build.
