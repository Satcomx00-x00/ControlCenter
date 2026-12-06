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
    /// Rust target triple of the agent binary (picks the update file).
    #[serde(default)]
    pub target: String,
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
    /// The file session runs (credentials accepted).
    FilesOpened {
        session: SessionId,
    },
    /// The file session ended or was refused.
    FilesClosed {
        session: SessionId,
        error: Option<String>,
    },
    FileReply {
        session: SessionId,
        id: u32,
        reply: FileReply,
    },
    /// Live metrics, sent every few seconds while the server asks for them.
    Metrics(Metrics),
    /// Hardware / OS / software snapshot. Sent after connecting and when it changes.
    Inventory(Inventory),
    /// An `AgentUpdate` could not be applied (the agent keeps running its version).
    UpdateFailed {
        version: String,
        error: String,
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
    /// Open a file session as the OS user in `credentials` (checked like a shell).
    FilesOpen {
        session: SessionId,
        credentials: Credentials,
    },
    FileRequest {
        session: SessionId,
        id: u32,
        op: FileOp,
    },
    FilesClose {
        session: SessionId,
    },
    /// Start (true) or stop (false) sending `Metrics`.
    MetricsWatch {
        on: bool,
    },
    /// Replace the agent binary with `version`: download it over a WebSocket at
    /// `download_path`, check `signature` (minisign, see `release`) and restart.
    AgentUpdate {
        version: String,
        size: u64,
        signature: String,
        download_path: String,
    },
    Ping,
}

// ----- signed releases -----

/// Release signing (minisign). CI signs every update binary with the trusted
/// comment `cc-agent <version> <target>`; agents and the server accept a file
/// only if the signature is valid for this key AND the comment names exactly
/// the version and target they expect, so a valid signature cannot be replayed
/// for another version or platform.
pub mod release {
    use minisign_verify::{PublicKey, Signature};

    /// Public half of the release signing key.
    pub const PUBLIC_KEY: &str = "RWTP2Er4DG1fNJ9deIwZkNgnBMxIRgV+LS64gLZ7kiUBXWYUlOLl7KcM";

    /// GitHub releases of the project.
    pub const RELEASES_URL: &str =
        "https://github.com/Satcomx00-x00/ControlCenter/releases/download";

    /// Agent targets built by the release workflow.
    pub const AGENT_TARGETS: &[&str] = &[
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
    ];

    /// Release asset name of the raw agent binary for `target`.
    pub fn update_asset(target: &str) -> String {
        format!("update-{target}.bin")
    }

    pub fn agent_comment(version: &str, target: &str) -> String {
        format!("cc-agent {version} {target}")
    }

    /// Checks `data` against a minisign `.minisig` text and the expected comment.
    pub fn verify(data: &[u8], signature: &str, expected_comment: &str) -> Result<(), String> {
        verify_with(PUBLIC_KEY, data, signature, expected_comment)
    }

    pub fn verify_with(
        key: &str,
        data: &[u8],
        signature: &str,
        expected_comment: &str,
    ) -> Result<(), String> {
        let pk = PublicKey::from_base64(key).map_err(|e| format!("bad public key: {e}"))?;
        let sig = Signature::decode(signature).map_err(|e| format!("bad signature: {e}"))?;
        pk.verify(data, &sig, false)
            .map_err(|e| format!("signature check failed: {e}"))?;
        if sig.trusted_comment() != expected_comment {
            return Err(format!(
                "signed for {:?}, expected {expected_comment:?}",
                sig.trusted_comment()
            ));
        }
        Ok(())
    }
}

// ----- files -----

/// Largest chunk for `FileOp::Read` / `FileOp::Write` (raw bytes).
pub const FILE_CHUNK_MAX: u32 = 1024 * 1024;

/// One file operation, run by the agent as the session's OS user.
/// Paths are absolute, in the machine's own syntax.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FileOp {
    /// The user's home directory and the filesystem roots (drives on Windows).
    Home,
    List {
        path: String,
    },
    Stat {
        path: String,
    },
    /// Up to `len` bytes (at most `FILE_CHUNK_MAX`) from `offset`.
    Read {
        path: String,
        offset: u64,
        len: u32,
    },
    /// Writes base64 `data` at `offset`. `create` starts a new file; it fails
    /// if the file exists, unless `overwrite`.
    Write {
        path: String,
        offset: u64,
        data: String,
        #[serde(default)]
        create: bool,
        #[serde(default)]
        overwrite: bool,
    },
    Mkdir {
        path: String,
    },
    Remove {
        path: String,
        #[serde(default)]
        recursive: bool,
    },
    Rename {
        from: String,
        to: String,
    },
}

impl FileOp {
    /// Changes the machine (audited).
    pub fn is_write(&self) -> bool {
        matches!(
            self,
            FileOp::Write { .. }
                | FileOp::Mkdir { .. }
                | FileOp::Remove { .. }
                | FileOp::Rename { .. }
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Link,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix seconds.
    pub modified: Option<i64>,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum FileReply {
    Home {
        home: String,
        roots: Vec<String>,
        separator: char,
    },
    List {
        path: String,
        entries: Vec<DirEntry>,
    },
    Stat {
        entry: DirEntry,
    },
    /// Base64 bytes; `eof` when the end of the file was reached.
    Data {
        data: String,
        eof: bool,
    },
    Done,
    Error {
        message: String,
    },
}

/// UI <-> server on `/api/machines/{id}/files`. First client message: `Auth`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FilesClientMessage {
    Auth {
        token: String,
        credentials: Credentials,
    },
    Request {
        id: u32,
        #[serde(flatten)]
        op: FileOp,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FilesServerMessage {
    Opened,
    Reply {
        id: u32,
        #[serde(flatten)]
        reply: FileReply,
    },
    Closed {
        error: Option<String>,
    },
}

// ----- metrics and inventory -----

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Metrics {
    /// Unix seconds when sampled.
    pub at: i64,
    /// Average over all cores, 0-100.
    pub cpu: f32,
    pub cpu_per_core: Vec<f32>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    /// 1/5/15 minutes; absent on Windows.
    pub load: Option<[f64; 3]>,
    pub uptime: u64,
    pub processes: u32,
    pub disks: Vec<DiskUsage>,
    pub net: Vec<NetRate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskUsage {
    pub mount: String,
    pub total: u64,
    pub available: u64,
}

/// Bytes per second since the previous sample.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetRate {
    pub name: String,
    pub rx: u64,
    pub tx: u64,
}

/// Messages from the server on `/api/machines/{id}/metrics` (after `Auth`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MetricsServerMessage {
    Metrics(Metrics),
    Closed { error: Option<String> },
}

/// First (and only) client message on `/api/machines/{id}/metrics`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MetricsClientMessage {
    Auth { token: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inventory {
    /// Unix seconds when collected (ignored when comparing snapshots).
    pub collected_at: i64,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub mem_total: u64,
    pub disks: Vec<DiskInfo>,
    pub interfaces: Vec<NetInterface>,
    pub software: Vec<Software>,
}

impl Inventory {
    /// Same content, ignoring when it was collected.
    pub fn same_as(&self, other: &Inventory) -> bool {
        Inventory {
            collected_at: 0,
            ..self.clone()
        } == Inventory {
            collected_at: 0,
            ..other.clone()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskInfo {
    pub mount: String,
    pub fs: String,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub mac: Option<String>,
    pub addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Software {
    pub name: String,
    pub version: Option<String>,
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
    /// Free-form labels set by operators (e.g. "prod", "paris", "kiosk").
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Largest number of tags on one machine, and longest tag.
pub const MAX_TAGS: usize = 32;
pub const MAX_TAG_LEN: usize = 64;

/// Checks and normalizes a tag list: trimmed, case-insensitive duplicates
/// removed (first spelling kept), no commas or control characters.
pub fn normalize_tags(tags: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > MAX_TAG_LEN {
            return Err(format!("tag longer than {MAX_TAG_LEN} characters: {t}"));
        }
        if t.chars().any(|c| c == ',' || c.is_control()) {
            return Err(format!(
                "tags cannot contain commas or control characters: {t:?}"
            ));
        }
        if !out.iter().any(|o| o.to_lowercase() == t.to_lowercase()) {
            out.push(t.to_string());
        }
    }
    if out.len() > MAX_TAGS {
        return Err(format!("at most {MAX_TAGS} tags per machine"));
    }
    Ok(out)
}

/// `PUT /api/machines/{id}/tags`: replaces the machine's tags.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetTagsRequest {
    pub tags: Vec<String>,
}

/// `POST /api/tags/{tag}`: adds (or removes) one tag on many machines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TagMachinesRequest {
    #[serde(default)]
    pub add: Vec<AgentId>,
    #[serde(default)]
    pub remove: Vec<AgentId>,
}

/// `GET /api/tags`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagCount {
    pub tag: String,
    pub machines: u32,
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
    fn file_messages_are_flat_json() {
        let msg: FilesClientMessage = serde_json::from_str(
            r#"{"type":"request","id":7,"op":"read","path":"/etc/hosts","offset":0,"len":10}"#,
        )
        .unwrap();
        let FilesClientMessage::Request {
            id: 7,
            op: FileOp::Read { path, len: 10, .. },
        } = msg
        else {
            panic!("{msg:?}")
        };
        assert_eq!(path, "/etc/hosts");
        let reply = FilesServerMessage::Reply {
            id: 7,
            reply: FileReply::Done,
        };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"type":"reply","id":7,"reply":"done"}"#
        );
        let w: FileOp =
            serde_json::from_str(r#"{"op":"write","path":"/x","offset":0,"data":""}"#).unwrap();
        assert!(w.is_write());
    }

    #[test]
    fn tags_are_normalized() {
        let t = |v: &[&str]| normalize_tags(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            t(&[" Prod ", "prod", "", "Paris"]).unwrap(),
            vec!["Prod", "Paris"]
        );
        assert!(t(&["a,b"]).is_err());
        assert!(t(&[&"x".repeat(65)]).is_err());
        let many: Vec<String> = (0..33).map(|i| i.to_string()).collect();
        assert!(normalize_tags(&many).is_err());
    }

    #[test]
    fn inventory_comparison_ignores_time() {
        let a = Inventory {
            collected_at: 1,
            hostname: "h".into(),
            ..Default::default()
        };
        let b = Inventory {
            collected_at: 2,
            ..a.clone()
        };
        assert!(a.same_as(&b));
        assert!(!a.same_as(&Inventory {
            hostname: "x".into(),
            ..b
        }));
    }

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

/// One audit record (`GET /api/audit`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    /// Unix seconds.
    pub ts: i64,
    /// Operator name, or `agent:<id>` / `cli` for non-operator events.
    pub actor: String,
    /// e.g. `shell.open`, `files.write`, `tags.set`, `agent.update`.
    pub action: String,
    /// Usually a machine id.
    pub target: Option<String>,
    pub detail: Option<String>,
}

/// `GET /api/machines/{id}/inventory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryResponse {
    pub inventory: Option<Inventory>,
}
