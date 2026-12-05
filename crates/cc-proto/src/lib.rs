//! Wire protocol shared by the Control Center server, agents and UI.
//!
//! Agents keep one outbound WebSocket to the server (`/agent/ws`), so they work
//! behind NAT. Every message is one JSON text frame. Terminal bytes travel as
//! base64 inside JSON to keep a single frame type.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type AgentId = Uuid;
pub type SessionId = Uuid;

/// OS login for a shell or file session. Never logged, never stored.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    /// `user`, `DOMAIN\user` or `user@domain`.
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OsKind {
    Windows,
    Linux,
    Macos,
    Other,
}

/// Static facts about a machine, sent once per connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInfo {
    pub hostname: String,
    pub os: OsKind,
    pub os_version: String,
    pub arch: String,
    pub agent_version: String,
}

/// Whether a graphical session exists that Kyber can stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DesktopState {
    /// A user session is active. `kind` is e.g. "windows", "x11", "wayland", "aqua".
    Active { kind: String },
    /// A graphical stack runs but nobody is logged in (login screen / lock screen).
    LoginScreen { kind: String },
    /// No graphical environment: Server Core, headless Linux, SSH-only box.
    Headless,
}

impl DesktopState {
    pub fn has_display(&self) -> bool {
        !matches!(self, DesktopState::Headless)
    }
}

/// The local Kyber controller as seen by the agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KyberStatus {
    /// Controller port (HTTPS on TCP, QUIC on UDP).
    pub port: u16,
    /// The controller answers on its port.
    pub running: bool,
    /// Host name or IP clients should use, if the agent was told one
    /// (VPN address, public DNS name). `None` = let the server pick.
    pub public_host: Option<String>,
    /// Set once the agent configured this controller for Control Center.
    #[serde(default)]
    pub managed: Option<KyberManaged>,
    /// Last configuration failure, if any.
    #[serde(default)]
    pub setup_error: Option<String>,
}

/// How the agent configured the local Kyber controller.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KyberManaged {
    /// OIDC issuer the controller trusts (the server's external URL).
    pub issuer: String,
    /// Names in the controller's TLS certificate.
    pub names: Vec<String>,
    /// Certificate expiry, unix seconds.
    pub cert_expires: i64,
}

/// What the server wants the controller to look like.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KyberSetup {
    pub issuer: String,
    /// OIDC client id = expected token audience, unique per machine.
    pub client_id: String,
    pub ca_pem: String,
    /// Names for the controller certificate.
    pub names: Vec<String>,
}

/// State that changes over time, re-sent whenever it changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineStatus {
    pub desktop: DesktopState,
    pub kyber: Option<KyberStatus>,
    /// Progress or failure of an operator-requested Kyber install.
    #[serde(default)]
    pub kyber_install: Option<String>,
    pub logged_in_users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessage {
    /// First message of a known agent.
    Hello {
        agent_id: AgentId,
        secret: String,
        info: MachineInfo,
    },
    /// First message of a new agent, with the fleet enrollment token.
    Enroll {
        token: String,
        info: MachineInfo,
    },
    Status(MachineStatus),
    ShellOpened {
        session: SessionId,
    },
    ShellOutput {
        session: SessionId,
        data: String,
    },
    ShellExit {
        session: SessionId,
        code: Option<u32>,
        error: Option<String>,
    },
    /// Certificate signing request for the Kyber controller (answer to `KyberSetup`).
    KyberCsr {
        csr_pem: String,
    },
    Pong,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// Accepted. `secret` is set only after enrollment: the agent must store it.
    Welcome {
        agent_id: AgentId,
        secret: Option<String>,
    },
    Rejected {
        reason: String,
    },
    /// Open a terminal as the OS user in `credentials`. The agent checks them
    /// with the OS (PAM / LogonUser) and forgets them right after.
    ShellOpen {
        session: SessionId,
        cols: u16,
        rows: u16,
        credentials: Credentials,
    },
    ShellInput {
        session: SessionId,
        data: String,
    },
    ShellResize {
        session: SessionId,
        cols: u16,
        rows: u16,
    },
    ShellClose {
        session: SessionId,
    },
    /// Configure the local Kyber controller: the agent answers with `KyberCsr`.
    KyberSetup(KyberSetup),
    /// Signed controller certificate (leaf + CA), for the last `KyberCsr`.
    KyberCert {
        setup: KyberSetup,
        cert_pem: String,
        expires: i64,
    },
    /// The server refused to configure Kyber (reason for the operator).
    KyberSetupFailed {
        reason: String,
    },
    /// Install Kyber (Windows): download the pinned installer over a WebSocket
    /// at `download_path` on the server, check its SHA-256, run it silently
    /// with OIDC (`issuer`, `client_id`) as the only login method.
    KyberInstall {
        version: String,
        issuer: String,
        client_id: String,
        sha256: String,
        size: u64,
        download_path: String,
    },
    Ping,
}

/// Messages between the UI terminal and the server (`/api/machines/{id}/shell`).
/// The first client message must be `Auth`: browsers cannot set headers on a
/// WebSocket, and a token in the URL would end up in logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TermClientMessage {
    Auth {
        token: String,
        cols: u16,
        rows: u16,
        credentials: Credentials,
    },
    Input {
        data: String,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TermServerMessage {
    /// The agent accepted the credentials and the shell runs.
    Opened,
    Output {
        data: String,
    },
    Exit {
        code: Option<u32>,
        error: Option<String>,
    },
}

// ----- REST API types -----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Machine {
    pub id: AgentId,
    pub info: MachineInfo,
    pub online: bool,
    pub last_seen: i64,
    pub remote_addr: Option<String>,
    pub status: Option<MachineStatus>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConnectMode {
    /// Let the server decide: desktop when one is streamable, shell otherwise.
    Auto,
    Desktop,
    Shell,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub mode: ConnectMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum ConnectResponse {
    /// Open `url` (the Kyber web client; it renews its token itself), or start
    /// the native client with `native`.
    Desktop {
        url: String,
        expires_at: i64,
        native: NativeDesktop,
    },
    /// Open the terminal WebSocket at this path on the server.
    Shell { ws_path: String },
}

/// Arguments for the native `kyclient` (`--auth-oidc-token`, refresh through
/// `--kyhub-url` / `--kyhub-machine-id` / `--auth-oidc-refresh-token`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeDesktop {
    pub host: String,
    pub port: u16,
    pub token: String,
    pub refresh_token: String,
    pub kyhub_url: String,
    pub machine_id: AgentId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshConnectionRequest {
    pub refresh_token: String,
}

/// kyhub-compatible `:refresh-connection` answer, as Kyber's clients expect it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshConnectionResponse {
    pub auth_token: String,
    pub auth_refresh_token: String,
    pub auth_token_expires_at: String,
}

pub mod b64 {
    use base64::{Engine, engine::general_purpose::STANDARD};

    pub fn encode(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    pub fn decode(s: &str) -> Option<Vec<u8>> {
        STANDARD.decode(s).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_message_round_trip() {
        let msg = AgentMessage::ShellOutput {
            session: Uuid::nil(),
            data: b64::encode(b"hi\r\n"),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""type":"shell_output""#));
        let back: AgentMessage = serde_json::from_str(&json).unwrap();
        match back {
            AgentMessage::ShellOutput { data, .. } => {
                assert_eq!(b64::decode(&data).unwrap(), b"hi\r\n")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn credentials_debug_hides_password() {
        let c = Credentials {
            username: "bob".into(),
            password: "hunter2".into(),
        };
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn desktop_state_tagging() {
        let json = serde_json::to_string(&DesktopState::Active { kind: "x11".into() }).unwrap();
        assert_eq!(json, r#"{"state":"active","kind":"x11"}"#);
        assert!(!DesktopState::Headless.has_display());
    }
}
