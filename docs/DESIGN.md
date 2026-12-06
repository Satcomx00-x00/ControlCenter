# Control Center: design

Remote administration of Windows, Linux and macOS machines, built in Rust.
[Kyber](https://kyber-27201e.gitlab.io/docs/) provides remote desktop.
Control Center provides everything else: the machine list, shells, files,
inventory and Kyber's configuration.

## Components

| Component | Runs on | Role |
|---|---|---|
| `cc-server` | One Linux host, a systemd service with SQLite | Private CA, operator logins, agent hub, terminal relay, Kyber tokens, audit log |
| `cc-agent` | Every machine, as a service (SYSTEM/root) | Outbound WebSocket to the server; reports OS, desktop state, Kyber and its VPN IP; runs shells; installs and configures Kyber |
| Operator UI | Web (served by `cc-server`); Tauri 2 for desktop and Android | Leptos (Rust/WASM) |
| `cc-proto` | Shared | Wire types (JSON over WebSocket) |

Kyber stays an untouched dependency, licensed AGPL-3.0. Control Center never
embeds or links Kyber code. It only signs the JWTs that Kyber controllers
accept, and opens Kyber's web client or native client.

## Network and trust

- Agents connect **outbound** to `wss://server/agent/ws`, so the shell, files and inventory work behind NAT.
- Kyber video needs a **direct** path to each controller (port 8080 by default) over a VPN overlay such as NetBird, Tailscale or WireGuard. The agent detects its VPN IP (100.64.0.0/10 or a WireGuard interface). An address set per machine takes priority.
- `cc-server` runs a **private CA**. It issues the server's certificate and, from step 2, certificates for every Kyber controller. Operators install the CA once per device.
- Enrollment token: `cc1.<secret>.<CA sha256>`. The agent accepts the server only if the TLS chain includes the CA with that fingerprint **and** the leaf certificate verifies against that CA. The token works for one machine (configurable) and expires (24 h by default).
- After enrollment, each agent holds its own random secret; the server stores only its SHA-256.
- Operators log in with local accounts (argon2 password hashes). The server returns a bearer token (HS256 JWT signed with a key kept on the server). OIDC comes later.
- Kyber: `cc-server` is a minimal **OIDC provider** (`/.well-known/openid-configuration`, `/oidc/jwks`, RS256 key in `data_dir/oidc.key`). Each controller's OIDC backend trusts it as issuer, with `client_id` = `audience` = `cc-machine-<agent id>`, so a token works on exactly one machine. Controllers fetch the JWKS over HTTPS through the OS trust store, which is why the agent adds the CA there.
- Name constraints: the CA may only vouch for `ca_permitted` (by default the server's names, 100.64.0.0/10, localhost and 127.0.0.0/8). They are fixed when the CA is created. Leaf certificates carry names in the SAN only, with a fixed CN.

## Connecting to a machine

- **Connect** opens the desktop when the machine has a display (a login or lock screen counts) and Kyber is running. Otherwise it opens the shell. An **Open shell** button is always available.
- **Desktop**: `POST /api/machines/{id}/connect` returns the Kyber web client URL `https://<host>:<port>/webclient/#kyber=<envelope>`. The envelope is Kyber's handoff format: a 5-minute access token, a refresh token, `kyhub_url` and the machine id. It also returns the arguments for the native `kyclient` (`--auth-oidc-token`, `--auth-oidc-refresh-token`, `--kyhub-url`, `--kyhub-machine-id`).
- **Refresh**: the Kyber clients renew tokens through `POST /kyhub/machines/{id}:refresh-connection`, which is kyhub-compatible. Refresh tokens rotate on each use and are bound to one machine. They stop working at logout (`POST /api/logout`) and when the operator's login expires.
- **Shell**: the operator enters an OS username and password. The agent checks them with the OS (PAM `login` service on Linux and macOS; `LogonUserW` on Windows), then starts a PTY running as that user (`su - user` as root; ConPTY plus `CreateProcessAsUserW` on Windows). Credentials are never stored or logged.
- **Files**: a file browser running as an OS user, after the same password check as the shell. Operations are list, stat, read, write, mkdir, remove and rename, on absolute paths. Files move in chunks of up to 1 MiB through the server, and the OS enforces the user's permissions:
  - Unix, agent running as root: a `cc-agent files-worker` child process with the user's uid, gid and groups, talking JSON lines over stdin/stdout. It exits with the session.
  - Windows: a thread impersonating the `LogonUserW` token. This is refused if the agent cannot act as the user (that needs the SYSTEM service).
  - The agent's own user: a plain thread.
  The audit log records opens, writes, deletes, renames and download starts.
- **Metrics**: live only, never stored. The agent samples CPU, per-core CPU, memory, swap, load, disks, network rates and process count every 2 s, and only while at least one operator watches (`MetricsWatch` on/off from the server).
- **Inventory**: hostname, OS, kernel, CPU, memory, disks, network interfaces and installed software. Software comes from the Uninstall registry keys on Windows; dpkg, rpm, pacman or apk on Linux; and `.app` bundles on macOS. The agent sends it on connect and re-checks it every 6 hours, sending only when something changed. The server keeps the latest copy, and `GET /api/machines?q=` matches every word against the info, status and inventory.
- **Tags**: free-form labels on machines (any text except commas and control characters, up to 64 characters, at most 32 per machine). They are case-insensitive: a duplicate in another case is dropped, and the first spelling is kept. `PUT /api/machines/{id}/tags` replaces a machine's list, and `POST /api/tags/{tag}` `{add, remove}` tags many machines at once. `GET /api/tags` lists tags with their machine counts. `GET /api/machines?tags=a,b` returns the machines that have all the listed tags, and `q=` also searches tags. Other filters, all combinable: `os=windows|linux|macos`, `online=true|false` and `desktop=active|login_screen|headless`. Tags live on the server only; agents never see them.
- **Audit log**: logins, shell open and close, desktop sessions, file operations, Kyber installs and agent updates. Shell contents are not recorded.

## Kyber management (agent)

- The agent reports Kyber (port, running, address, `managed`, `setup_error`). When it is not configured for this server, the server sends `KyberSetup`, and the agent replies with a CSR. The key is generated on the machine and never leaves it. The server signs the machine's address only, after checking that it is permitted, is not the server's own name, and is not used by another machine. Certificates last 397 days and are renewed 30 days before expiry.
- The agent then installs the CA in the OS trust store (certutil, update-ca-certificates or update-ca-trust, security). It writes `cc-controller.pem` and `cc-controller.key` next to `kyber_config.toml`, readable only by SYSTEM and Administrators or by the config file's owner. It sets `tls_cert`/`tls_key` and `[kycontroller.auth.oidc]` in the config without touching anything else, keeps `kyber_config.toml.cc-backup`, and restarts the `kyber` service (on macOS: by hand for now).
- Windows: an operator calls `POST /api/machines/{id}/kyber/install`. The installer is not code-signed, and GitLab publishes no checksums, so an admin first pins one with `cc-server kyber-fetch [--version V | --file F --version V]`, which shows the SHA-256 and asks for approval. Agents download the pinned file from the server over the CA-pinned connection, using a single-use link valid for 10 minutes. They check its size and SHA-256, then run it with `/S /OIDC=1 /OIDCISSUER=<server> /OIDCCLIENTID=cc-machine-<id> /OIDCCLAIM=sub /STARTMODE=service`. OIDC is the only login method, so no Basic account ever exists. The normal setup above then adds the certificate and audience, and keeps Basic off. Progress and errors appear in the status as `kyber_install`.
- Linux and macOS: Kyber publishes no packages for them, so the agent only detects and configures an existing install.

## Agent binaries: no dependencies

Each agent is a single file that needs nothing installed on the machine
(no VC++ runtime, no OpenSSL, no libpam package). It may still run OS tools
such as `su`, `loginctl` or `sc.exe`.

| Target | Build | Runtime needs | Shell password check |
|---|---|---|---|
| Windows x64/arm64 | MSVC, static CRT (`+crt-static`) | built-in Windows DLLs only | `LogonUserW` |
| Linux glibc x64/arm64 | `cargo zigbuild --target <arch>-unknown-linux-gnu.2.17` | glibc ≥ 2.17 (RHEL 7+, Debian 8+, Ubuntu 14.04+) | PAM, `libpam` loaded with `dlopen` only when a shell login is requested |
| Linux musl x64/arm64 (Alpine) | `cargo zigbuild --target <arch>-unknown-linux-musl`, fully static | none | `/etc/shadow` with musl `crypt()` (sha512/sha256/md5/bcrypt; no LDAP/SSSD) |
| macOS x64/arm64 | native build on macOS | system libraries only | PAM via `dlopen` |

TLS uses rustls with aws-lc-rs, compiled into the binary. The agent trusts
only the pinned CA, so it never reads the system certificate store.

## Distribution and updates

- GitHub releases from `Satcomx00-x00/ControlCenter` (a public repository).
- Agent setup: `mise use -g "github:Satcomx00-x00/ControlCenter[matching=cc-agent]"`, then run `cc-agent install --server URL --token T` once as admin. That enrolls the machine, copies the binary to a fixed system path and registers a service. mise picks the archive for the OS, CPU and C library (glibc 2.17 build or static musl build on Linux).
- Releases: `.github/workflows/release.yml` runs on a `v*` tag that matches the crate version. It builds:
  - the agent for Windows, glibc and musl Linux, and macOS, each on x64 and arm64;
  - the server for Linux x64 and arm64.

  It then signs every file with minisign and publishes a GitHub release. The assets are `cc-agent-<v>-<target>.{zip,tar.gz}` (for mise), `cc-server-<v>-<target>.tar.gz`, raw `update-<target>.bin` agent binaries for self-update, and a `.minisig` for each file. A manual run builds and signs but publishes nothing.
- Signing: every `update-<target>.bin` has the trusted comment `cc-agent <version> <target>`. The public key is built into the server and the agents (`cc_proto::release::PUBLIC_KEY`), and the secret key is the `MINISIGN_SECRET_KEY` GitHub Actions secret. A file is accepted only if its signature is valid **and** its comment names exactly the version and target expected, so a valid signature cannot be replayed onto another version or platform.
- Updates: the admin runs `cc-server agent-fetch <version>`. The server downloads the release's update binaries (or reads `--from DIR`, for offline installs), verifies them, keeps them and pins the version; `cc-server agent-unpin` stops offering updates. Every agent running another version is offered the update on connect, and again every minute if the pin changes while it is connected. The same version is offered to the same agent at most once an hour, so a failing update cannot loop. The agent downloads the file from the server over its CA-pinned connection, using a single-use link (machines need no internet access), and checks the signature again with its own built-in key. It then swaps the binary and restarts:
  - Unix: an atomic rename, then exec in place (same PID for systemd and launchd).
  - Windows: rename the running `.exe` aside and put the new file in place. The service then exits without reporting "stopped", so the service manager's failure actions start the new binary; a foreground agent starts its successor itself.

  Failures are reported back (`agent.update.failed` in the audit log), and the old binary keeps running.
- Logs: Linux uses journald (stderr). The Windows service writes `%ProgramData%\cc-agent\logs\agent.log`, rotated at 10 MiB with one older file kept. macOS writes `/Library/Logs/cc-agent.log`.
- Releases also carry the Tauri desktop builds and a signed Android APK. iOS comes later.

## Operator UI

- **Web UI** (`crates/cc-ui`): Leptos 0.8, client-side rendered, compiled to WebAssembly with trunk. Look and components follow shadcn/ui (zinc palette, light and dark), with Lucide icons inlined as SVG (ISC license, notice in `icons.rs`); no JavaScript or CSS framework. `cc-server`'s build script embeds the built files (pre-gzipped) into the binary, so one file serves the API and a UI of the same version. `ui_dir` in the config serves a folder instead (UI development).
- Same origin as the API: no CORS needed, bearer token in `sessionStorage` (one tab, gone when it closes), WebSockets authenticate with their first message.
- Strict Content Security Policy: scripts only from the server plus the SHA-256 of trunk's inline loader (computed at build time), no `eval` except WebAssembly compilation, `connect-src 'self'`, no framing. Hashed asset names are cached for a year; `index.html` is revalidated.
- **Terminal in pure Rust**: `vt100` keeps the screen state (escape sequences, 256 and true colours, alternate screen, 5000 lines of scrollback), and the UI draws it on a canvas. Key presses become xterm sequences, with application cursor mode, modifiers and function keys. Also: bracketed paste, selection that copies on release, and Ctrl+C that copies when text is selected. A key row (Esc, Tab, sticky Ctrl, arrows) appears on touch screens. No JavaScript terminal.
- **Desktop**: Connect opens Kyber's web client in a new tab (opened during the click, so popup blockers allow it). In the Tauri desktop app, the native `kyclient` is used when installed, with the web client as fallback.
- **Apps** (Tauri 2, desktop and Android): set up once with a server link `https://host:port#ca=<sha256>`, shown by `cc-server` (also as a QR code). The app pins that CA itself, so nothing is installed in the OS trust store. Browsers still need the CA installed.

### UI design decisions

Who it is for: admins who run a fleet and open the console to act on one machine. Direction from the owner: the shadcn/ui look. Energy 1 (quiet), rhythm 2 (pages differ by job), motion 1 (state changes only).

- **Dashboard job**: answer "which machine needs me?". "Needs attention" comes first (offline, Kyber failed or stopped, older agent); the fleet summary and recent activity support it. No stat-card row, no ring chart.
- **Colour has roles**: neutral zinc for structure; green, amber and red only for state (online, needs a look, failure or destructive action), each with a darker text shade that keeps 4.5:1 contrast. One accent, blue, only for live metrics (sparklines, gauges); counts such as the fleet bars stay neutral.
- **System font stack**: an admin tool should look native and load nothing; no web font.
- **Monospace** only for values you could type in a shell (paths, ids, versions, IP addresses). It is the one identity motif.
- **Flat cards**: borders, no shadows. Elevation only for what floats over the page (menus, dialogs, toasts). The top bar keeps a light blur so content scrolling under it stays legible.
- **Lucide icons**: they come with the shadcn direction; each icon names its action or object, none are decorative.
- **Motion**: none beyond colour transitions; skeletons are static and say what is loading; `prefers-reduced-motion` turns transitions off.
- **Accessibility**: every input has a label, menus and the drawer close on Escape and give focus back to their button, dialogs move focus inside, offline actions are real disabled buttons, every load has a loading, empty and error state.

## Roadmap

1. ✅ Server, agent and protocol, with enrollment and the shell
2. ✅ Desktop handoff and Kyber configuration (OIDC provider, controller certificates)
   2b. ✅ Kyber silent install on Windows, operator-triggered (server-pinned installer)
3. ✅ File transfer, inventory, live metrics
4. ✅ Tags
5. ✅ Updates and release CI (signed releases, server-relayed self-update, service logging)
6. Operator UI
   - 6a ✅ Web UI embedded in `cc-server`: dashboard (fleet health, machines needing attention, recent activity), machine list (search, faceted filters, tags, bulk tagging, row actions), machine page (live metrics, details, tags, inventory and activity tabs, Kyber install), tags, audit log, command palette (Ctrl+K), light and dark themes, desktop handoff, terminal, file browser
   - 6b Tauri desktop app (server link with CA pinning, native `kyclient`)
   - 6c Android app (Tauri mobile, signed APK in releases)

## Known limits (v1)

- A slow terminal viewer slows the other terminals on the same agent (one reader per agent).
- A failed OS login (PAM or LogonUser delay of about 2 s) briefly delays other messages to that agent.
- Windows: opening a shell for another user requires the agent to run as the LocalSystem service.
  This path has not yet been tested on a real service install.
