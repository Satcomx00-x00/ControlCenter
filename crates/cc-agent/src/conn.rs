//! The WebSocket to the server: enrollment, then a reconnecting session loop.

use std::{path::PathBuf, time::Duration};

use anyhow::Context;
use cc_proto::{AgentMessage, MachineInfo, MachineStatus, OsKind, ServerMessage};
use futures_util::{SinkExt, StreamExt};
use tokio::{net::TcpStream, sync::mpsc};
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, tungstenite::Message};

use crate::{
    desktop, kyber,
    shell::Shells,
    state::{self, State},
    tls,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const STATUS_EVERY: Duration = Duration::from_secs(15);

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
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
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
    let url = state::ws_url(server);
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
            };
            state.save(dir)?;
            let _ = ws.close(None).await;
            Ok(state)
        }
        ServerMessage::Rejected { reason } => anyhow::bail!("enrollment rejected: {reason}"),
        other => anyhow::bail!("unexpected reply {other:?}"),
    }
}

fn status(state: &State) -> MachineStatus {
    let (desktop, logged_in_users) = desktop::detect();
    MachineStatus {
        desktop,
        kyber: kyber::detect(state.kyber_config.as_ref(), state.public_host.as_deref()),
        logged_in_users,
    }
}

/// Runs forever, reconnecting with exponential backoff.
pub async fn run_forever(dir: PathBuf) -> anyhow::Result<()> {
    let mut backoff = Duration::from_secs(1);
    loop {
        let state = State::load(&dir)?;
        let started = std::time::Instant::now();
        match session(&state).await {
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

async fn session(state: &State) -> anyhow::Result<()> {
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
            tick.tick().await;
            let st = state.clone();
            let now = tokio::task::spawn_blocking(move || status(&st)).await?;
            if last.as_ref() != Some(&now) {
                out_tx.send(AgentMessage::Status(now.clone())).await?;
                last = Some(now);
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
                ServerMessage::Welcome { .. } | ServerMessage::Rejected { .. } => {}
            }
        }
        shells.close_all();
        anyhow::Ok(())
    };

    tokio::select! {
        r = writer => r,
        r = status_loop => r,
        r = reader => r,
    }
}
