//! Operator REST API and the terminal WebSocket.

use std::time::Duration;

use axum::{
    Json,
    extract::{
        FromRequestParts, Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use cc_proto::{
    AgentId, LoginRequest, LoginResponse, Machine, ServerMessage, TermClientMessage,
    TermServerMessage,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;

use crate::{AppState, auth};

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        tracing::error!(%err, "internal error");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

/// An authenticated operator, from `Authorization: Bearer <token>`.
pub struct Operator(#[allow(dead_code)] pub String);

impl FromRequestParts<AppState> for Operator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .and_then(|t| state.keys.verify(t))
            .map(Operator)
            .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "login required".into()))
    }
}

pub async fn ca_pem(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/x-pem-file")],
        state.pki.ca_pem.clone(),
    )
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let hash = state.db.operator_hash(&req.username)?;
    let password = req.password;
    let ok = tokio::task::spawn_blocking(move || {
        hash.is_some_and(|h| auth::verify_password(&password, &h))
    })
    .await
    .map_err(anyhow::Error::from)?;
    if !ok {
        state.db.audit(&req.username, "login.failed", None, None);
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "wrong username or password".into(),
        ));
    }
    let (token, expires_at) = state
        .keys
        .issue(&req.username, state.config.session_hours)?;
    state.db.audit(&req.username, "login", None, None);
    Ok(Json(LoginResponse { token, expires_at }))
}

pub async fn machines(
    State(state): State<AppState>,
    _op: Operator,
) -> Result<Json<Vec<Machine>>, ApiError> {
    let online = state.hub.online().await;
    let mut list = state.db.machines()?;
    for m in &mut list {
        m.online = online.contains(&m.id);
    }
    Ok(Json(list))
}

// ----- terminal -----

pub async fn shell_ws(
    ws: WebSocketUpgrade,
    Path(agent_id): Path<AgentId>,
    State(state): State<AppState>,
) -> Response {
    ws.on_upgrade(move |socket| async move {
        if let Err(err) = shell_session(socket, agent_id, state).await {
            tracing::debug!(%agent_id, %err, "terminal session ended");
        }
    })
}

async fn send_term(socket: &mut WebSocket, msg: &TermServerMessage) -> anyhow::Result<()> {
    socket
        .send(Message::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

async fn shell_session(
    mut socket: WebSocket,
    agent_id: AgentId,
    state: AppState,
) -> anyhow::Result<()> {
    // First message: operator token + OS credentials.
    let first = tokio::time::timeout(Duration::from_secs(30), socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("no auth message"))?
        .ok_or_else(|| anyhow::anyhow!("closed"))??;
    let Message::Text(text) = first else {
        anyhow::bail!("expected auth")
    };
    let TermClientMessage::Auth {
        token,
        cols,
        rows,
        credentials,
    } = serde_json::from_str(&text)?
    else {
        anyhow::bail!("expected auth");
    };
    let Some(operator) = state.keys.verify(&token) else {
        send_term(
            &mut socket,
            &TermServerMessage::Exit {
                code: None,
                error: Some("login required".into()),
            },
        )
        .await?;
        return Ok(());
    };
    let Some(agent) = state.hub.agent(agent_id).await else {
        send_term(
            &mut socket,
            &TermServerMessage::Exit {
                code: None,
                error: Some("machine is offline".into()),
            },
        )
        .await?;
        return Ok(());
    };

    let session = uuid::Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel::<TermServerMessage>(256);
    state.hub.add_session(session, agent_id, tx).await;
    let os_user = credentials.username.clone();
    state.db.audit(
        &operator,
        "shell.open",
        Some(&agent_id.to_string()),
        Some(&format!("os_user={os_user} session={session}")),
    );
    agent
        .tx
        .send(ServerMessage::ShellOpen {
            session,
            cols,
            rows,
            credentials,
        })
        .await?;

    let (mut sink, mut stream) = socket.split();
    let to_ui = async {
        while let Some(msg) = rx.recv().await {
            let exit = matches!(msg, TermServerMessage::Exit { .. });
            sink.send(Message::Text(serde_json::to_string(&msg)?.into()))
                .await?;
            if exit {
                break;
            }
        }
        let _ = sink.close().await;
        anyhow::Ok(())
    };
    let from_ui = async {
        while let Some(frame) = stream.next().await {
            let text = match frame? {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue,
            };
            let msg = match serde_json::from_str::<TermClientMessage>(&text)? {
                TermClientMessage::Input { data } => ServerMessage::ShellInput { session, data },
                TermClientMessage::Resize { cols, rows } => ServerMessage::ShellResize {
                    session,
                    cols,
                    rows,
                },
                TermClientMessage::Auth { .. } => continue,
            };
            if agent.tx.send(msg).await.is_err() {
                break;
            }
        }
        anyhow::Ok(())
    };

    let result = tokio::select! {
        r = to_ui => r,
        r = from_ui => r,
    };
    let _ = agent.tx.send(ServerMessage::ShellClose { session }).await;
    state.hub.remove_session(session).await;
    state.db.audit(
        &operator,
        "shell.close",
        Some(&agent_id.to_string()),
        Some(&format!("os_user={os_user} session={session}")),
    );
    result
}
