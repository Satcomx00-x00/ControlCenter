//! The agent's persistent state: server, pinned CA and credentials.

use std::path::{Path, PathBuf};

use anyhow::Context;
use cc_proto::{AgentId, KyberManaged};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    /// Base URL, e.g. `https://100.64.0.1:8443`.
    pub server: String,
    /// SHA-256 of the server's CA certificate (from the enrollment token).
    pub ca_fingerprint: String,
    pub agent_id: AgentId,
    pub secret: String,
    /// Kyber config file, when not in a standard location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kyber_config: Option<PathBuf>,
    /// Address viewers use for this machine's Kyber controller (overrides VPN detection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_host: Option<String>,
    /// Name of the Kyber service to restart after configuring it (default "kyber").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kyber_service: Option<String>,
    /// How this agent configured the local Kyber controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kyber_managed: Option<KyberManaged>,
    /// Kyber was installed by this agent (OIDC only): Basic stays disabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kyber_installed_by_agent: bool,
}

pub fn default_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CC_AGENT_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(pd).join("cc-agent")
    } else {
        PathBuf::from("/etc/cc-agent")
    }
}

fn path(dir: &Path) -> PathBuf {
    dir.join("state.toml")
}

impl State {
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        let p = path(dir);
        let text = std::fs::read_to_string(&p)
            .with_context(|| format!("reading {} (is this machine enrolled?)", p.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))
    }

    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let p = path(dir);
        std::fs::write(&p, toml::to_string_pretty(self)?)
            .with_context(|| format!("writing {}", p.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
        }
        // On Windows, %ProgramData%\cc-agent inherits an ACL that lets users
        // read files; the service install tightens it (see service.rs).
        Ok(())
    }
}

#[cfg(test)]
pub fn ws_url(server: &str) -> String {
    ws_url_path(server, "/agent/ws")
}

pub fn ws_url_path(server: &str, path: &str) -> String {
    let base = server.trim_end_matches('/');
    let base = base
        .strip_prefix("https://")
        .map(|h| format!("wss://{h}"))
        .unwrap_or_else(|| base.to_string());
    format!("{base}{path}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn ws_url() {
        assert_eq!(
            super::ws_url("https://10.0.0.1:8443/"),
            "wss://10.0.0.1:8443/agent/ws"
        );
    }
}
