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

#[derive(serde::Deserialize)]
pub struct MachinesQuery {
    /// Words that must all appear in the machine's info, status, inventory or tags.
    q: Option<String>,
    /// Comma-separated tags the machine must all have (case-insensitive).
    tags: Option<String>,
    /// `windows`, `linux`, `macos` or `other`.
    os: Option<String>,
    online: Option<bool>,
    /// `active`, `login_screen` or `headless`.
    desktop: Option<String>,
}

/// Does `m` pass every filter of `query` (except `q`, done in SQL)?
fn matches(m: &Machine, query: &MachinesQuery, os: Option<cc_proto::OsKind>) -> bool {
    use cc_proto::DesktopState;
    let tags_ok = query.tags.as_deref().is_none_or(|wanted| {
        wanted
            .split(',')
            .map(|t| t.trim().to_lowercase())
            .filter(|t| !t.is_empty())
            .all(|w| m.tags.iter().any(|t| t.to_lowercase() == w))
    });
    let desktop_ok = query.desktop.as_deref().is_none_or(|d| {
        matches!(
            (d, m.status.as_ref().map(|s| &s.desktop)),
            ("active", Some(DesktopState::Active { .. }))
                | ("login_screen", Some(DesktopState::LoginScreen { .. }))
                | ("headless", Some(DesktopState::Headless))
        )
    });
    tags_ok
        && desktop_ok
        && os.is_none_or(|os| m.info.os == os)
        && query.online.is_none_or(|o| m.online == o)
}

pub async fn machines(
    State(state): State<AppState>,
    _op: Operator,
    axum::extract::Query(query): axum::extract::Query<MachinesQuery>,
) -> Result<Json<Vec<Machine>>, ApiError> {
    let bad = |what: &str, v: &str| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("unknown {what} filter: {v}"),
        )
    };
    if let Some(d) = query.desktop.as_deref()
        && !matches!(d, "active" | "login_screen" | "headless")
    {
        return Err(bad("desktop", d));
    }
    let os = query
        .os
        .as_deref()
        .map(|v| {
            serde_json::from_value::<cc_proto::OsKind>(serde_json::Value::String(v.to_lowercase()))
                .map_err(|_| bad("os", v))
        })
        .transpose()?;
    let online = state.hub.online().await;
    let mut list = state.db.machines()?;
    for m in &mut list {
        m.online = online.contains(&m.id);
    }
    if let Some(q) = query.q.as_deref().filter(|q| !q.trim().is_empty()) {
        let hits = state.db.search(q)?;
        list.retain(|m| hits.contains(&m.id));
    }
    list.retain(|m| matches(m, &query, os));
    Ok(Json(list))
}

#[derive(serde::Deserialize)]
pub struct AuditQuery {
    before: Option<i64>,
    limit: Option<u32>,
    q: Option<String>,
    target: Option<String>,
}

/// `GET /api/audit?q=&target=&before=&limit=`: the audit log, newest first.
pub async fn audit(
    State(state): State<AppState>,
    _op: Operator,
    axum::extract::Query(query): axum::extract::Query<AuditQuery>,
) -> Result<Json<Vec<cc_proto::AuditEntry>>, ApiError> {
    let q = query.q.as_deref().map(str::trim).filter(|q| !q.is_empty());
    let target = query.target.as_deref().filter(|t| !t.is_empty());
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    Ok(Json(state.db.audit_list(query.before, limit, q, target)?))
}

/// `GET /api/machines/{id}`.
pub async fn machine(
    State(state): State<AppState>,
    _op: Operator,
    Path(id): Path<AgentId>,
) -> Result<Json<Machine>, ApiError> {
    let mut m = state
        .db
        .machines()?
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unknown machine".into()))?;
    m.online = state.hub.online().await.contains(&m.id);
    Ok(Json(m))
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

/// `GET /api/machines/{id}/inventory`: the latest snapshot the agent sent.
pub async fn inventory(
    State(state): State<AppState>,
    _op: Operator,
    Path(id): Path<AgentId>,
) -> Result<Json<cc_proto::InventoryResponse>, ApiError> {
    state
        .db
        .machine(id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unknown machine".into()))?;
    Ok(Json(cc_proto::InventoryResponse {
        inventory: state.db.inventory(id)?,
    }))
}

/// Reads the first WebSocket message (30 s timeout) as JSON.
async fn first_message<T: serde::de::DeserializeOwned>(
    socket: &mut WebSocket,
) -> anyhow::Result<T> {
    let first = tokio::time::timeout(Duration::from_secs(30), socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("no auth message"))?
        .ok_or_else(|| anyhow::anyhow!("closed"))??;
    let Message::Text(text) = first else {
        anyhow::bail!("expected auth")
    };
    Ok(serde_json::from_str(&text)?)
}

async fn send_json(socket: &mut WebSocket, msg: &impl serde::Serialize) -> anyhow::Result<()> {
    socket
        .send(Message::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

/// `/api/machines/{id}/files` (WebSocket): file browser as an OS user.
pub async fn files_ws(
    ws: WebSocketUpgrade,
    Path(agent_id): Path<AgentId>,
    State(state): State<AppState>,
) -> Response {
    // Write chunks are up to 1 MiB, base64 in JSON.
    ws.max_message_size(4 << 20)
        .on_upgrade(move |socket| async move {
            if let Err(err) = files_session(socket, agent_id, state).await {
                tracing::debug!(%agent_id, %err, "file session ended");
            }
        })
}

/// Short description of a file operation for the audit log.
fn describe(op: &cc_proto::FileOp) -> Option<(&'static str, String)> {
    use cc_proto::FileOp::*;
    Some(match op {
        Read {
            path, offset: 0, ..
        } => ("files.read", path.clone()),
        Write {
            path, create: true, ..
        } => ("files.write", path.clone()),
        Mkdir { path } => ("files.mkdir", path.clone()),
        Remove { path, recursive } => ("files.remove", format!("{path} recursive={recursive}")),
        Rename { from, to } => ("files.rename", format!("{from} -> {to}")),
        _ => return None,
    })
}

async fn files_session(
    mut socket: WebSocket,
    agent_id: AgentId,
    state: AppState,
) -> anyhow::Result<()> {
    use cc_proto::{FilesClientMessage, FilesServerMessage};
    let closed = |e: &str| FilesServerMessage::Closed {
        error: Some(e.to_string()),
    };
    let FilesClientMessage::Auth { token, credentials } = first_message(&mut socket).await? else {
        anyhow::bail!("expected auth");
    };
    let Some(operator) = state.keys.verify(&token) else {
        return send_json(&mut socket, &closed("login required")).await;
    };
    let Some(agent) = state.hub.agent(agent_id).await else {
        return send_json(&mut socket, &closed("machine is offline")).await;
    };

    let session = uuid::Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel::<FilesServerMessage>(64);
    state.hub.add_files(session, agent_id, tx).await;
    let os_user = credentials.username.clone();
    let target = agent_id.to_string();
    state.db.audit(
        &operator,
        "files.open",
        Some(&target),
        Some(&format!("os_user={os_user} session={session}")),
    );
    agent
        .tx
        .send(ServerMessage::FilesOpen {
            session,
            credentials,
        })
        .await?;

    let (mut sink, mut stream) = socket.split();
    let to_ui = async {
        while let Some(msg) = rx.recv().await {
            let end = matches!(msg, FilesServerMessage::Closed { .. });
            sink.send(Message::Text(serde_json::to_string(&msg)?.into()))
                .await?;
            if end {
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
            let FilesClientMessage::Request { id, op } = serde_json::from_str(&text)? else {
                continue;
            };
            if let Some((action, detail)) = describe(&op) {
                state.db.audit(
                    &operator,
                    action,
                    Some(&target),
                    Some(&format!("os_user={os_user} {detail}")),
                );
            }
            if agent
                .tx
                .send(ServerMessage::FileRequest { session, id, op })
                .await
                .is_err()
            {
                break;
            }
        }
        anyhow::Ok(())
    };
    let result = tokio::select! {
        r = to_ui => r,
        r = from_ui => r,
    };
    let _ = agent.tx.send(ServerMessage::FilesClose { session }).await;
    state.hub.remove_files(session).await;
    state.db.audit(
        &operator,
        "files.close",
        Some(&target),
        Some(&format!("os_user={os_user} session={session}")),
    );
    result
}

/// `/api/machines/{id}/metrics` (WebSocket): live metrics while connected.
/// The agent samples only while at least one viewer is connected.
pub async fn metrics_ws(
    ws: WebSocketUpgrade,
    Path(agent_id): Path<AgentId>,
    State(state): State<AppState>,
) -> Response {
    ws.on_upgrade(move |socket| async move {
        if let Err(err) = metrics_session(socket, agent_id, state).await {
            tracing::debug!(%agent_id, %err, "metrics viewer ended");
        }
    })
}

async fn metrics_session(
    mut socket: WebSocket,
    agent_id: AgentId,
    state: AppState,
) -> anyhow::Result<()> {
    use cc_proto::{MetricsClientMessage, MetricsServerMessage};
    let MetricsClientMessage::Auth { token } = first_message(&mut socket).await?;
    if state.keys.verify(&token).is_none() {
        return send_json(
            &mut socket,
            &MetricsServerMessage::Closed {
                error: Some("login required".into()),
            },
        )
        .await;
    }
    if state.db.machine(agent_id)?.is_none() {
        return send_json(
            &mut socket,
            &MetricsServerMessage::Closed {
                error: Some("unknown machine".into()),
            },
        )
        .await;
    }
    let (mut rx, first) = state.hub.watch_metrics(agent_id).await;
    if first && let Some(agent) = state.hub.agent(agent_id).await {
        let _ = agent
            .tx
            .send(ServerMessage::MetricsWatch { on: true })
            .await;
    }
    let result = async {
        loop {
            tokio::select! {
                m = rx.recv() => match m {
                    Ok(m) => send_json(&mut socket, &MetricsServerMessage::Metrics(m)).await?,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                },
                frame = socket.next() => match frame {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => continue,
                },
            }
        }
        anyhow::Ok(())
    }
    .await;
    if state.hub.unwatch_metrics(agent_id).await
        && let Some(agent) = state.hub.agent(agent_id).await
    {
        let _ = agent
            .tx
            .send(ServerMessage::MetricsWatch { on: false })
            .await;
    }
    result
}

/// `PUT /api/machines/{id}/tags`: replaces the machine's tags; returns them.
pub async fn set_tags(
    State(state): State<AppState>,
    Operator(operator): Operator,
    Path(id): Path<AgentId>,
    Json(req): Json<cc_proto::SetTagsRequest>,
) -> Result<Json<cc_proto::SetTagsRequest>, ApiError> {
    let tags =
        cc_proto::normalize_tags(&req.tags).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    state
        .db
        .machine(id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unknown machine".into()))?;
    state.db.set_tags(id, &tags)?;
    state.db.audit(
        &operator,
        "tags.set",
        Some(&id.to_string()),
        Some(&tags.join(",")),
    );
    Ok(Json(cc_proto::SetTagsRequest { tags }))
}

/// `GET /api/tags`: tags in use with their machine counts.
pub async fn tags(
    State(state): State<AppState>,
    _op: Operator,
) -> Result<Json<Vec<cc_proto::TagCount>>, ApiError> {
    Ok(Json(state.db.tag_counts()?))
}

/// `POST /api/tags/{tag}` `{"add":[ids],"remove":[ids]}`: bulk tagging.
pub async fn tag_machines(
    State(state): State<AppState>,
    Operator(operator): Operator,
    Path(tag): Path<String>,
    Json(req): Json<cc_proto::TagMachinesRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tag = match cc_proto::normalize_tags(std::slice::from_ref(&tag)) {
        Ok(mut t) if t.len() == 1 => t.remove(0),
        Ok(_) => return Err(ApiError(StatusCode::BAD_REQUEST, "empty tag".into())),
        Err(e) => return Err(ApiError(StatusCode::BAD_REQUEST, e)),
    };
    let changed = state.db.tag_machines(&tag, &req.add, &req.remove)?;
    state.db.audit(
        &operator,
        "tags.bulk",
        None,
        Some(&format!(
            "tag={tag} add={} remove={} changed={changed}",
            req.add.len(),
            req.remove.len()
        )),
    );
    Ok(Json(serde_json::json!({ "changed": changed })))
}
