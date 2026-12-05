//! The WebSocket to the server: enrollment, then a reconnecting session loop.

use std::{path::PathBuf, time::Duration};

use anyhow::Context;
use cc_proto::{AgentMessage, MachineInfo, MachineStatus, OsKind, ServerMessage};
use futures_util::{SinkExt, StreamExt};
use tokio::{net::TcpStream, sync::mpsc};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, tungstenite::Message};

use std::sync::Arc;

use crate::{
    desktop, kyber, kyber_install, kyber_setup,
    shell::Shells,
    state::{self, State},
    tls,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const STATUS_EVERY: Duration = Duration::from_secs(15);
const METRICS_EVERY: Duration = Duration::from_secs(2);
/// The inventory is re-collected this often and sent only when it changed.
const INVENTORY_EVERY: Duration = Duration::from_secs(6 * 3600);

pub fn machine_info() -> MachineInfo {
    let os = if cfg!(windows) {
        OsKind::Windows
    } else if cfg!(target_os = "linux") {
        OsKind::Linux
    } else if cfg!(target_os = "macos") {
        OsKind::Macos
    } else {
        OsKind::Other
    };
    MachineInfo {
        hostname: hostname(),
        os,
        os_version: os_version(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: crate::update::VERSION.to_string(),
        target: crate::update::TARGET.to_string(),
    }
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn os_version() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        if let Some(v) = text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")) {
            return v.trim_matches('"').to_string();
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(o) = std::process::Command::new("sw_vers")
        .arg("-productVersion")
        .output()
    {
        return format!("macOS {}", String::from_utf8_lossy(&o.stdout).trim());
    }
    #[cfg(windows)]
    if let Ok(o) = std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .output()
    {
        return String::from_utf8_lossy(&o.stdout).trim().to_string();
    }
    std::env::consts::OS.to_string()
}

async fn connect(server: &str, ca_fingerprint: &str) -> anyhow::Result<Ws> {
    connect_path(server, ca_fingerprint, "/agent/ws").await
}

/// Downloads a file the server streams as binary frames over a WebSocket at
/// `path` into `dest`. Checks the size; returns the SHA-256 (hex).
pub async fn download(
    state: &State,
    path: &str,
    dest: &std::path::Path,
    size: u64,
) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    let mut ws = connect_path(&state.server, &state.ca_fingerprint, path).await?;
    let mut file = tokio::fs::File::create(dest)
        .await
        .with_context(|| format!("creating {}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut got = 0u64;
    while let Some(frame) = ws.next().await {
        match frame? {
            Message::Binary(chunk) => {
                got += chunk.len() as u64;
                anyhow::ensure!(got <= size, "download is larger than announced");
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    file.flush().await?;
    drop(file);
    anyhow::ensure!(got == size, "download incomplete ({got} of {size} bytes)");
    Ok(hex::encode(hasher.finalize()))
}

/// WebSocket to `path` on the server, trusting only the pinned CA.
pub async fn connect_path(server: &str, ca_fingerprint: &str, path: &str) -> anyhow::Result<Ws> {
    let url = state::ws_url_path(server, path);
    let connector = Connector::Rustls(tls::client_config(ca_fingerprint));
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_tungstenite::connect_async_tls_with_config(&url, None, false, Some(connector)),
    )
    .await
    .context("connection timed out")?
    .with_context(|| format!("connecting to {url}"))?;
    Ok(ws)
}

async fn send(ws: &mut Ws, msg: &AgentMessage) -> anyhow::Result<()> {
    ws.send(Message::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

async fn recv_server(ws: &mut Ws) -> anyhow::Result<ServerMessage> {
    loop {
        match ws.next().await.context("connection closed")?? {
            Message::Text(t) => return Ok(serde_json::from_str(&t)?),
            Message::Close(_) => anyhow::bail!("connection closed"),
            _ => continue,
        }
    }
}

/// One-time enrollment with a `cc1.` token. Saves the state file.
pub async fn enroll(dir: &std::path::Path, server: &str, token: &str) -> anyhow::Result<State> {
    let fp = token
        .split('.')
        .nth(2)
        .filter(|f| f.len() == 64 && token.starts_with("cc1."))
        .context("not a Control Center enrollment token (expected cc1.<secret>.<fingerprint>)")?;
    let mut ws = connect(server, fp).await?;
    send(
        &mut ws,
        &AgentMessage::Enroll {
            token: token.to_string(),
            info: machine_info(),
        },
    )
    .await?;
    match recv_server(&mut ws).await? {
        ServerMessage::Welcome {
            agent_id,
            secret: Some(secret),
        } => {
            let state = State {
                server: server.trim_end_matches('/').to_string(),
                ca_fingerprint: fp.to_string(),
                agent_id,
                secret,
                kyber_config: None,
                public_host: None,
                kyber_service: None,
                kyber_managed: None,
                kyber_installed_by_agent: false,
            };
            state.save(dir)?;
            let _ = ws.close(None).await;
            Ok(state)
        }
        ServerMessage::Rejected { reason } => anyhow::bail!("enrollment rejected: {reason}"),
        other => anyhow::bail!("unexpected reply {other:?}"),
    }
}

/// Last Kyber configuration error, reported in the status until a setup succeeds.
type SetupError = Arc<std::sync::Mutex<Option<String>>>;

fn status(
    dir: &std::path::Path,
    fallback: &State,
    setup_error: &SetupError,
    install: &SetupError,
) -> MachineStatus {
    // Re-read the state: Kyber setup updates it while connected.
    let state = State::load(dir).unwrap_or_else(|_| fallback.clone());
    let (desktop, logged_in_users) = desktop::detect();
    let kyber =
        kyber::detect(state.kyber_config.as_ref(), state.public_host.as_deref()).map(|mut k| {
            k.managed = kyber_setup::current(&state);
            k.setup_error = setup_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            k
        });
    MachineStatus {
        desktop,
        kyber,
        logged_in_users,
        kyber_install: install.lock().unwrap_or_else(|e| e.into_inner()).clone(),
    }
}

/// Runs forever, reconnecting with exponential backoff.
pub async fn run_forever(dir: PathBuf) -> anyhow::Result<()> {
    let mut backoff = Duration::from_secs(1);
    loop {
        let state = State::load(&dir)?;
        let started = std::time::Instant::now();
        match session(&dir, &state).await {
            Ok(()) => tracing::info!("disconnected"),
            Err(err) => tracing::warn!("connection error: {err:#}"),
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(1);
        }
        tracing::info!(?backoff, "reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

async fn session(dir: &std::path::Path, state: &State) -> anyhow::Result<()> {
    let mut ws = connect(&state.server, &state.ca_fingerprint).await?;
    send(
        &mut ws,
        &AgentMessage::Hello {
            agent_id: state.agent_id,
            secret: state.secret.clone(),
            info: machine_info(),
        },
    )
    .await?;
    match recv_server(&mut ws).await? {
        ServerMessage::Welcome { .. } => tracing::info!(server = %state.server, "connected"),
        ServerMessage::Rejected { reason } => anyhow::bail!("server rejected this agent: {reason}"),
        other => anyhow::bail!("unexpected reply {other:?}"),
    }

    let (mut sink, mut stream) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<AgentMessage>(512);
    let mut shells = Shells::new(out_tx.clone());
    let mut files = crate::files::Files::new(out_tx.clone());
    // Live metrics are sampled only while the server says someone watches.
    let (metrics_on, mut metrics_watch) = tokio::sync::watch::channel(false);
    let setup_error: SetupError = Arc::default();
    // Progress / failure of an operator-requested Kyber install.
    let install_state: SetupError = Arc::default();
    // Wakes the status loop right away (e.g. after Kyber was configured).
    let status_now = Arc::new(tokio::sync::Notify::new());
    let mut pending_setup: Option<kyber_setup::Pending> = None;

    let writer = async {
        while let Some(msg) = out_rx.recv().await {
            sink.send(Message::Text(serde_json::to_string(&msg)?.into()))
                .await?;
        }
        anyhow::Ok(())
    };

    let status_loop = async {
        let mut last: Option<MachineStatus> = None;
        let mut tick = tokio::time::interval(STATUS_EVERY);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = status_now.notified() => {}
            }
            let (st, dir, err, inst) = (
                state.clone(),
                dir.to_path_buf(),
                setup_error.clone(),
                install_state.clone(),
            );
            let now = tokio::task::spawn_blocking(move || status(&dir, &st, &err, &inst)).await?;
            if last.as_ref() != Some(&now) {
                out_tx.send(AgentMessage::Status(now.clone())).await?;
                last = Some(now);
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };

    let metrics_loop = async {
        let sampler = Arc::new(std::sync::Mutex::new(None::<crate::sysmon::Sampler>));
        loop {
            metrics_watch.wait_for(|on| *on).await?;
            let mut tick = tokio::time::interval(METRICS_EVERY);
            while *metrics_watch.borrow() {
                tokio::select! {
                    _ = tick.tick() => {}
                    r = metrics_watch.changed() => { r?; continue; }
                }
                let s = sampler.clone();
                let m = tokio::task::spawn_blocking(move || {
                    let mut s = s.lock().unwrap_or_else(|e| e.into_inner());
                    if s.is_none() {
                        *s = crate::sysmon::Sampler::new();
                    }
                    s.as_mut().map(|s| s.sample())
                })
                .await?;
                if let Some(m) = m {
                    out_tx.send(AgentMessage::Metrics(m)).await?;
                }
            }
            // Next viewer starts fresh (no stale CPU / network deltas).
            *sampler.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };

    let inventory_loop = async {
        let mut last: Option<cc_proto::Inventory> = None;
        let mut tick = tokio::time::interval(INVENTORY_EVERY);
        loop {
            tick.tick().await;
            let inv = tokio::task::spawn_blocking(crate::sysmon::inventory).await?;
            if !last.as_ref().is_some_and(|l| l.same_as(&inv)) {
                out_tx.send(AgentMessage::Inventory(inv.clone())).await?;
                last = Some(inv);
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };

    let reader = async {
        while let Some(frame) = stream.next().await {
            let text = match frame? {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue,
            };
            let msg: ServerMessage = match serde_json::from_str(&text) {
                Ok(m) => m,
                Err(err) => {
                    tracing::warn!(%err, "unknown server message");
                    continue;
                }
            };
            match msg {
                ServerMessage::Ping => {
                    let _ = out_tx.send(AgentMessage::Pong).await;
                }
                ServerMessage::ShellOpen {
                    session,
                    cols,
                    rows,
                    credentials,
                } => {
                    shells.open(session, cols, rows, credentials).await;
                }
                ServerMessage::ShellInput { session, data } => shells.input(session, &data),
                ServerMessage::ShellResize {
                    session,
                    cols,
                    rows,
                } => shells.resize(session, cols, rows),
                ServerMessage::ShellClose { session } => shells.close(session),
                ServerMessage::FilesOpen {
                    session,
                    credentials,
                } => files.open(session, credentials).await,
                ServerMessage::FileRequest { session, id, op } => {
                    files.request(session, id, op).await
                }
                ServerMessage::FilesClose { session } => files.close(session),
                ServerMessage::AgentUpdate {
                    version,
                    size,
                    signature,
                    download_path,
                } => {
                    let (dir, out) = (dir.to_path_buf(), out_tx.clone());
                    tokio::spawn(async move {
                        tracing::info!(%version, "update requested by the server");
                        // Returns only on failure: success restarts the process.
                        if let Err(err) =
                            crate::update::apply(&dir, &version, size, &signature, &download_path)
                                .await
                        {
                            tracing::warn!(%version, "update failed: {err:#}");
                            let _ = out
                                .send(AgentMessage::UpdateFailed {
                                    version,
                                    error: format!("{err:#}"),
                                })
                                .await;
                        }
                    });
                }
                ServerMessage::MetricsWatch { on } => {
                    let _ = metrics_on.send(on);
                }
                ServerMessage::KyberSetup(setup) => match kyber_setup::make_csr(setup) {
                    Ok((pending, csr_pem)) => {
                        pending_setup = Some(pending);
                        let _ = out_tx.send(AgentMessage::KyberCsr { csr_pem }).await;
                    }
                    Err(err) => {
                        *setup_error.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(format!("{err:#}"));
                        status_now.notify_one();
                    }
                },
                ServerMessage::KyberCert {
                    setup,
                    cert_pem,
                    expires,
                } => {
                    let Some(pending) = pending_setup.take().filter(|p| p.setup == setup) else {
                        tracing::warn!(
                            "ignoring a Kyber certificate that matches no pending request"
                        );
                        continue;
                    };
                    // Restarting Kyber takes seconds: do it off the message loop.
                    let (dir, err, notify) =
                        (dir.to_path_buf(), setup_error.clone(), status_now.clone());
                    tokio::spawn(async move {
                        let res = tokio::task::spawn_blocking(move || {
                            kyber_setup::apply(&dir, pending, &cert_pem, expires)
                        })
                        .await;
                        let res = res.map_err(anyhow::Error::from).and_then(|r| r);
                        *err.lock().unwrap_or_else(|e| e.into_inner()) = res.err().map(|e| {
                            tracing::warn!("configuring Kyber failed: {e:#}");
                            format!("{e:#}")
                        });
                        notify.notify_one();
                    });
                }
                ServerMessage::KyberInstall {
                    version,
                    issuer,
                    client_id,
                    sha256,
                    size,
                    download_path,
                } => {
                    let (dir, inst, notify) =
                        (dir.to_path_buf(), install_state.clone(), status_now.clone());
                    tokio::spawn(async move {
                        let set = |v: Option<String>| {
                            *inst.lock().unwrap_or_else(|e| e.into_inner()) = v;
                            notify.notify_one();
                        };
                        match kyber_install::install(
                            &dir,
                            &version,
                            &issuer,
                            &client_id,
                            &download_path,
                            &sha256,
                            size,
                            &set,
                        )
                        .await
                        {
                            Ok(()) => set(None),
                            Err(err) => {
                                tracing::warn!("Kyber install failed: {err:#}");
                                set(Some(format!("failed: {err:#}")));
                            }
                        }
                    });
                }
                ServerMessage::KyberSetupFailed { reason } => {
                    tracing::warn!(%reason, "server refused to configure Kyber");
                    *setup_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason);
                    status_now.notify_one();
                }
                ServerMessage::Welcome { .. } | ServerMessage::Rejected { .. } => {}
            }
        }
        shells.close_all();
        files.close_all();
        anyhow::Ok(())
    };

    tokio::select! {
        r = writer => r,
        r = status_loop => r,
        r = metrics_loop => r,
        r = inventory_loop => r,
        r = reader => r,
    }
}
