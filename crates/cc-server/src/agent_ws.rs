//! `/agent/ws`: the long-lived connection every agent keeps open.

use std::{
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use axum::{
    extract::{
        ConnectInfo, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
};
use cc_proto::{
    AgentId, AgentMessage, FilesServerMessage, KyberSetup, MachineStatus, ServerMessage,
    TermServerMessage,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;

use crate::{AppState, auth, hub::AgentHandle};

static NEXT_CONN: AtomicU64 = AtomicU64::new(1);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(25);

pub async fn handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
) -> Response {
    ws.max_message_size(4 << 20)
        .on_upgrade(move |socket| async move {
            if let Err(err) = run(socket, addr, state).await {
                tracing::debug!(%addr, %err, "agent connection ended");
            }
        })
}

async fn send(socket: &mut WebSocket, msg: &ServerMessage) -> anyhow::Result<()> {
    socket
        .send(Message::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

/// Reads the first message and authenticates the agent. Returns its id.
async fn handshake(
    socket: &mut WebSocket,
    addr: SocketAddr,
    state: &AppState,
) -> anyhow::Result<(AgentId, cc_proto::MachineInfo)> {
    let first = tokio::time::timeout(HELLO_TIMEOUT, socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("no hello within {HELLO_TIMEOUT:?}"))?
        .ok_or_else(|| anyhow::anyhow!("closed before hello"))??;
    let Message::Text(text) = first else {
        anyhow::bail!("expected a text hello")
    };
    let msg: AgentMessage = serde_json::from_str(&text)?;

    match msg {
        AgentMessage::Hello {
            agent_id,
            secret,
            info,
        } => {
            let ok = state
                .db
                .agent_secret_hash(agent_id)?
                .is_some_and(|stored| auth::digest_eq(&stored, &auth::sha256_hex(&secret)));
            if !ok {
                send(
                    socket,
                    &ServerMessage::Rejected {
                        reason: "unknown agent or bad secret".into(),
                    },
                )
                .await?;
                anyhow::bail!("agent {agent_id} failed authentication from {addr}");
            }
            send(
                socket,
                &ServerMessage::Welcome {
                    agent_id,
                    secret: None,
                },
            )
            .await?;
            Ok((agent_id, info))
        }
        AgentMessage::Enroll { token, info } => {
            let secret_ok = auth::EnrollToken::parse(&token)
                .map(|t| state.db.consume_enroll_token(&auth::sha256_hex(t.secret)))
                .transpose()?
                .unwrap_or(false);
            if !secret_ok {
                send(
                    socket,
                    &ServerMessage::Rejected {
                        reason: "invalid or expired enrollment token".into(),
                    },
                )
                .await?;
                anyhow::bail!("bad enrollment token from {addr}");
            }
            let agent_id = uuid::Uuid::new_v4();
            let secret = auth::random_secret();
            state
                .db
                .insert_agent(agent_id, &auth::sha256_hex(&secret), &info)?;
            state.db.audit(
                "agent",
                "agent.enroll",
                Some(&agent_id.to_string()),
                Some(&format!("{} from {addr}", info.hostname)),
            );
            send(
                socket,
                &ServerMessage::Welcome {
                    agent_id,
                    secret: Some(secret),
                },
            )
            .await?;
            Ok((agent_id, info))
        }
        other => anyhow::bail!("unexpected first message {other:?}"),
    }
}

async fn run(mut socket: WebSocket, addr: SocketAddr, state: AppState) -> anyhow::Result<()> {
    let (agent_id, info) = handshake(&mut socket, addr, &state).await?;
    state
        .db
        .agent_connected(agent_id, &info, &addr.ip().to_string())?;
    tracing::info!(%agent_id, host = %info.hostname, %addr, "agent connected");

    let conn_id = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<ServerMessage>(256);
    if let Some(old) = state
        .hub
        .register(
            agent_id,
            AgentHandle {
                conn_id,
                tx: tx.clone(),
            },
        )
        .await
    {
        tracing::warn!(%agent_id, "replacing an older connection of the same agent");
        drop(old);
    }

    // Runs another version than the pinned one: offer the update now, and
    // check again every minute (a version pinned while connected).
    let updates = async {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Some(msg) = crate::agent_pkg::offer(&state, agent_id, &info) {
                tx.send(msg).await?;
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };

    // Viewers may already be waiting (agent reconnected).
    if state.hub.metrics_watched(agent_id).await {
        tx.send(ServerMessage::MetricsWatch { on: true }).await?;
    }

    let (mut sink, mut stream) = socket.split();
    let writer = async {
        let mut ping = tokio::time::interval(PING_EVERY);
        loop {
            let msg = tokio::select! {
                m = rx.recv() => match m { Some(m) => m, None => break },
                _ = ping.tick() => ServerMessage::Ping,
            };
            let text = serde_json::to_string(&msg)?;
            sink.send(Message::Text(text.into())).await?;
        }
        anyhow::Ok(())
    };

    let mut kyber = KyberSetupState::default();
    let reader = async {
        while let Some(frame) = stream.next().await {
            let text = match frame? {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue,
            };
            let msg: AgentMessage = match serde_json::from_str(&text) {
                Ok(m) => m,
                Err(err) => {
                    tracing::warn!(%agent_id, %err, "bad agent message");
                    continue;
                }
            };
            match msg {
                AgentMessage::Status(status) => {
                    state.db.agent_status(agent_id, &status)?;
                    if let Some(msg) = kyber.on_status(&state, agent_id, &addr, &status)? {
                        tx.send(msg).await?;
                    }
                }
                AgentMessage::KyberCsr { csr_pem } => {
                    let msg = kyber.on_csr(&state, agent_id, &csr_pem);
                    tx.send(msg).await?;
                }
                AgentMessage::Pong => state.db.touch_agent(agent_id)?,
                AgentMessage::ShellOpened { session } => {
                    state
                        .hub
                        .to_session(agent_id, session, TermServerMessage::Opened)
                        .await;
                }
                AgentMessage::ShellOutput { session, data } => {
                    state
                        .hub
                        .to_session(agent_id, session, TermServerMessage::Output { data })
                        .await;
                }
                AgentMessage::ShellExit {
                    session,
                    code,
                    error,
                } => {
                    state
                        .hub
                        .to_session(agent_id, session, TermServerMessage::Exit { code, error })
                        .await;
                    state.hub.remove_session(session).await;
                }
                AgentMessage::FilesOpened { session } => {
                    state
                        .hub
                        .to_files(agent_id, session, FilesServerMessage::Opened)
                        .await;
                }
                AgentMessage::FilesClosed { session, error } => {
                    state
                        .hub
                        .to_files(agent_id, session, FilesServerMessage::Closed { error })
                        .await;
                    state.hub.remove_files(session).await;
                }
                AgentMessage::FileReply { session, id, reply } => {
                    state
                        .hub
                        .to_files(agent_id, session, FilesServerMessage::Reply { id, reply })
                        .await;
                }
                AgentMessage::Metrics(metrics) => {
                    state.hub.publish_metrics(agent_id, metrics).await
                }
                AgentMessage::Inventory(inventory) => {
                    state.db.agent_inventory(agent_id, &inventory)?
                }
                AgentMessage::UpdateFailed { version, error } => {
                    tracing::warn!(%agent_id, %version, %error, "agent update failed");
                    state.db.audit(
                        "server",
                        "agent.update.failed",
                        Some(&agent_id.to_string()),
                        Some(&format!("{version}: {error}")),
                    );
                }
                AgentMessage::Hello { .. } | AgentMessage::Enroll { .. } => {
                    tracing::warn!(%agent_id, "ignoring repeated handshake message");
                }
            }
        }
        anyhow::Ok(())
    };

    let result = tokio::select! {
        r = writer => r,
        r = reader => r,
        r = updates => r,
    };
    state.hub.unregister(agent_id, conn_id).await;
    let _ = state.db.touch_agent(agent_id);
    tracing::info!(%agent_id, "agent disconnected");
    result
}

/// Drives Kyber controller configuration for one agent connection.
#[derive(Default)]
struct KyberSetupState {
    /// Setup sent to the agent, waiting for its CSR.
    pending: Option<KyberSetup>,
    /// Last time a setup was sent, to avoid loops when it keeps failing.
    last_attempt: Option<std::time::Instant>,
}

const RETRY_AFTER: Duration = Duration::from_secs(600);
const RENEW_BEFORE_SECS: i64 = 30 * 86400;

impl KyberSetupState {
    fn on_status(
        &mut self,
        state: &AppState,
        agent_id: AgentId,
        addr: &SocketAddr,
        status: &MachineStatus,
    ) -> anyhow::Result<Option<ServerMessage>> {
        let Some(kyber) = &status.kyber else {
            return Ok(None);
        };
        let host = kyber
            .public_host
            .clone()
            .unwrap_or_else(|| addr.ip().to_string());
        let names = vec![host.clone()];
        let issuer = state.config.external_url();
        let up_to_date = kyber.managed.as_ref().is_some_and(|m| {
            m.issuer == issuer
                && m.names == names
                && m.cert_expires > crate::db::now() + RENEW_BEFORE_SECS
        });
        if up_to_date || self.last_attempt.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
            return Ok(None);
        }
        self.last_attempt = Some(std::time::Instant::now());

        // The controller certificate must not cover the server's own names or
        // another machine's address, or the CA must not vouch for it at all.
        let taken_by_other = state.db.machines()?.iter().any(|m| {
            m.id != agent_id
                && m.status
                    .as_ref()
                    .and_then(|s| s.kyber.as_ref())
                    .and_then(|k| k.managed.as_ref())
                    .is_some_and(|k| k.names.contains(&host))
        });
        let refusal = if state.config.cert_names().contains(&host) {
            Some(format!("{host} is the server's own name"))
        } else if taken_by_other {
            Some(format!(
                "{host} is already used by another machine's Kyber certificate"
            ))
        } else if !state.pki.permits(&host) {
            Some(format!(
                "{host} is outside the CA's permitted names (ca_permitted)"
            ))
        } else {
            None
        };
        if let Some(reason) = refusal {
            tracing::warn!(%agent_id, %reason, "not configuring Kyber");
            return Ok(Some(ServerMessage::KyberSetupFailed { reason }));
        }

        let setup = KyberSetup {
            issuer,
            client_id: crate::oidc::client_id(agent_id),
            ca_pem: state.pki.ca_pem.clone(),
            names,
        };
        tracing::info!(%agent_id, names = ?setup.names, "asking agent to configure Kyber");
        self.pending = Some(setup.clone());
        Ok(Some(ServerMessage::KyberSetup(setup)))
    }

    fn on_csr(&mut self, state: &AppState, agent_id: AgentId, csr_pem: &str) -> ServerMessage {
        let Some(setup) = self.pending.take() else {
            return ServerMessage::KyberSetupFailed {
                reason: "unexpected CSR".into(),
            };
        };
        match state.pki.sign_controller_csr(csr_pem, &setup.names) {
            Ok((cert_pem, expires)) => {
                state.db.audit(
                    "agent",
                    "kyber.cert",
                    Some(&agent_id.to_string()),
                    Some(&setup.names.join(",")),
                );
                ServerMessage::KyberCert {
                    setup,
                    cert_pem,
                    expires,
                }
            }
            Err(err) => {
                tracing::warn!(%agent_id, "refusing Kyber CSR: {err:#}");
                ServerMessage::KyberSetupFailed {
                    reason: format!("{err:#}"),
                }
            }
        }
    }
}
