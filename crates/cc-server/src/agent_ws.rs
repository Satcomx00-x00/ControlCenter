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
use cc_proto::{AgentId, AgentMessage, ServerMessage, TermServerMessage};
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
        .register(agent_id, AgentHandle { conn_id, tx })
        .await
    {
        tracing::warn!(%agent_id, "replacing an older connection of the same agent");
        drop(old);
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
                AgentMessage::Status(status) => state.db.agent_status(agent_id, &status)?,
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
    };
    state.hub.unregister(agent_id, conn_id).await;
    let _ = state.db.touch_agent(agent_id);
    tracing::info!(%agent_id, "agent disconnected");
    result
}
