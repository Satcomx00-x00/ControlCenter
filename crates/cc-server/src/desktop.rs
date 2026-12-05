//! Connecting to a machine: desktop (Kyber) or shell, and the kyhub-compatible
//! token refresh Kyber's clients call by themselves.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cc_proto::{
    AgentId, ConnectMode, ConnectRequest, ConnectResponse, Machine, NativeDesktop,
    RefreshConnectionRequest, RefreshConnectionResponse,
};

use crate::{
    AppState,
    api::{ApiError, Operator},
    auth, oidc,
};

/// Why the desktop cannot be opened, or `Ok((host, port))`.
fn desktop_target(state: &AppState, m: &Machine) -> Result<(String, u16), String> {
    if !m.online {
        return Err("machine is offline".into());
    }
    let status = m
        .status
        .as_ref()
        .ok_or("machine has not reported its status yet")?;
    if !status.desktop.has_display() {
        return Err("machine has no desktop".into());
    }
    let kyber = status.kyber.as_ref().ok_or("Kyber is not installed")?;
    if !kyber.running {
        return Err("Kyber is not running".into());
    }
    let managed = kyber
        .managed
        .as_ref()
        .ok_or_else(|| match &kyber.setup_error {
            Some(e) => format!("Kyber is not configured yet: {e}"),
            None => "Kyber is not configured yet".to_string(),
        })?;
    if managed.issuer != state.config.external_url() {
        return Err("Kyber is configured for another issuer; reconfiguration pending".into());
    }
    let host = kyber
        .public_host
        .clone()
        .or_else(|| m.remote_addr.clone())
        .ok_or("no address for this machine")?;
    if !managed.names.contains(&host) {
        return Err(format!("Kyber's certificate does not cover {host} yet"));
    }
    Ok((host, kyber.port))
}

fn kyhub_url(state: &AppState) -> String {
    format!("{}/kyhub", state.config.external_url())
}

pub async fn connect(
    State(state): State<AppState>,
    Operator(operator): Operator,
    Path(id): Path<AgentId>,
    Json(req): Json<ConnectRequest>,
) -> Result<Json<ConnectResponse>, ApiError> {
    let mut m = state
        .db
        .machine(id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unknown machine".into()))?;
    m.online = state.hub.agent(id).await.is_some();

    let target = desktop_target(&state, &m);
    let (host, port) = match (req.mode, target) {
        (ConnectMode::Shell, _) | (ConnectMode::Auto, Err(_)) => {
            return Ok(Json(ConnectResponse::Shell {
                ws_path: format!("/api/machines/{id}/shell"),
            }));
        }
        (ConnectMode::Desktop, Err(reason)) => return Err(ApiError(StatusCode::CONFLICT, reason)),
        (_, Ok(t)) => t,
    };

    let (token, exp) = oidc::access_token(&state, &operator, id)?;
    let refresh = auth::random_secret();
    // A desktop session may not outlive the operator's login.
    let session_end = crate::db::now() + i64::from(state.config.session_hours) * 3600;
    state.db.insert_desktop_session(
        &uuid::Uuid::new_v4().to_string(),
        &auth::sha256_hex(&refresh),
        &operator,
        id,
        session_end,
    )?;
    state.db.audit(
        &operator,
        "desktop.open",
        Some(&id.to_string()),
        Some(&format!("{host}:{port}")),
    );

    // Kyber web client handoff envelope (see webclient/handoff_parse.js).
    let envelope = serde_json::json!({
        "v": 1,
        "token": token,
        "exp": exp,
        "endpoints": [{ "host": host, "port": port }],
        "refresh_token": refresh,
        "kyhub_url": kyhub_url(&state),
        "kyhub_machine_id": id.to_string(),
    });
    let url_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let url = format!(
        "https://{url_host}:{port}/webclient/#kyber={}",
        URL_SAFE_NO_PAD.encode(envelope.to_string())
    );
    Ok(Json(ConnectResponse::Desktop {
        url,
        expires_at: exp,
        native: NativeDesktop {
            host,
            port,
            token,
            refresh_token: refresh,
            kyhub_url: kyhub_url(&state),
            machine_id: id,
        },
    }))
}

/// `POST /kyhub/machines/{id}:refresh-connection`, called by the Kyber web and
/// native clients shortly before their token expires. The refresh token is the
/// only credential (no cookies), and it rotates on every call.
pub async fn refresh_connection(
    State(state): State<AppState>,
    Path(action): Path<String>,
    Json(req): Json<RefreshConnectionRequest>,
) -> Result<Json<RefreshConnectionResponse>, ApiError> {
    let unauthorized = || ApiError(StatusCode::UNAUTHORIZED, "session ended".into());
    let id: AgentId = action
        .strip_suffix(":refresh-connection")
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".into()))?;
    let new_refresh = auth::random_secret();
    let operator = state
        .db
        .rotate_desktop_refresh(
            id,
            &auth::sha256_hex(&req.refresh_token),
            &auth::sha256_hex(&new_refresh),
        )?
        .ok_or_else(unauthorized)?;
    let (token, exp) = oidc::access_token(&state, &operator, id)?;
    let expires_at = time::OffsetDateTime::from_unix_timestamp(exp)
        .map_err(anyhow::Error::from)?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(anyhow::Error::from)?;
    Ok(Json(RefreshConnectionResponse {
        auth_token: token,
        auth_refresh_token: new_refresh,
        auth_token_expires_at: expires_at,
    }))
}

/// `POST /api/logout`: ends the operator's desktop sessions (at their next refresh).
pub async fn logout(
    State(state): State<AppState>,
    Operator(operator): Operator,
) -> Result<StatusCode, ApiError> {
    let n = state.db.revoke_desktop_sessions(&operator)?;
    state.db.audit(
        &operator,
        "logout",
        None,
        Some(&format!("desktop_sessions_revoked={n}")),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/machines/{id}/kyber/install`: installs the pinned Kyber installer
/// on a Windows machine that has no Kyber yet. The agent then configures it.
pub async fn install_kyber(
    State(state): State<AppState>,
    Operator(operator): Operator,
    Path(id): Path<AgentId>,
) -> Result<StatusCode, ApiError> {
    let conflict = |m: &str| ApiError(StatusCode::CONFLICT, m.to_string());
    let m = state
        .db
        .machine(id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "unknown machine".into()))?;
    let agent = state
        .hub
        .agent(id)
        .await
        .ok_or_else(|| conflict("machine is offline"))?;
    if m.info.os != cc_proto::OsKind::Windows {
        return Err(conflict(
            "automatic Kyber install is only available on Windows",
        ));
    }
    if m.status.as_ref().is_some_and(|s| s.kyber.is_some()) {
        return Err(conflict("Kyber is already installed"));
    }
    let inst = crate::kyber_pkg::load(&state.config.data_dir).ok_or_else(|| {
        conflict("no Kyber installer is pinned: run `cc-server kyber-fetch` first")
    })?;
    let token = state
        .downloads
        .issue(crate::kyber_pkg::path(&state.config.data_dir, &inst));
    agent
        .tx
        .send(cc_proto::ServerMessage::KyberInstall {
            version: inst.version.clone(),
            issuer: state.config.external_url(),
            client_id: oidc::client_id(id),
            sha256: inst.sha256.clone(),
            size: inst.size,
            download_path: format!("/agent/download/{token}"),
        })
        .await
        .map_err(|_| conflict("machine went offline"))?;
    state.db.audit(
        &operator,
        "kyber.install",
        Some(&id.to_string()),
        Some(&inst.version),
    );
    Ok(StatusCode::ACCEPTED)
}
