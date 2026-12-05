use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::Context;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address for HTTPS (UI, API, agent WebSocket).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Where the CA, keys and the SQLite database live.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// DNS names and IPs the server certificate is valid for (VPN IP, host name).
    /// `localhost` and `127.0.0.1` are always added.
    #[serde(default)]
    pub public_names: Vec<String>,
    /// Built web UI to serve at `/` (the Leptos `dist` folder). Optional.
    #[serde(default)]
    pub ui_dir: Option<PathBuf>,
    /// Lifetime of an operator login, in hours. Desktop sessions end with it.
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    /// URL controllers and browsers use to reach this server (OIDC issuer).
    /// Default: `https://<first public name>:<listen port>`.
    #[serde(default)]
    pub external_url: Option<String>,
    /// Names the CA may sign for (name constraints), as DNS names (`corp.example`
    /// also covers its subdomains) or IP networks in CIDR form. Fixed when the
    /// CA is created. Default: the public names, 100.64.0.0/10 (NetBird,
    /// Tailscale), localhost and 127.0.0.0/8.
    #[serde(default)]
    pub ca_permitted: Vec<String>,
    /// Lifetime of a desktop (Kyber) access token, in minutes; clients renew it.
    #[serde(default = "default_desktop_token_minutes")]
    pub desktop_token_minutes: u32,
}

fn default_desktop_token_minutes() -> u32 {
    5
}

fn default_listen() -> SocketAddr {
    "0.0.0.0:8443".parse().expect("valid default address")
}

fn default_data_dir() -> PathBuf {
    if cfg!(unix) {
        PathBuf::from("/var/lib/cc-server")
    } else {
        PathBuf::from("cc-server-data")
    }
}

fn default_session_hours() -> u32 {
    12
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            data_dir: default_data_dir(),
            public_names: Vec::new(),
            ui_dir: None,
            session_hours: default_session_hours(),
            external_url: None,
            ca_permitted: Vec::new(),
            desktop_token_minutes: default_desktop_token_minutes(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))
    }

    pub fn external_url(&self) -> String {
        match &self.external_url {
            Some(u) => u.trim_end_matches('/').to_string(),
            None => {
                let host = self
                    .public_names
                    .first()
                    .map(String::as_str)
                    .unwrap_or("localhost");
                let host = if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.to_string()
                };
                format!("https://{host}:{}", self.listen.port())
            }
        }
    }

    pub fn ca_permitted(&self) -> Vec<String> {
        let mut v = if self.ca_permitted.is_empty() {
            let mut d = vec![
                "100.64.0.0/10".to_string(),
                "localhost".into(),
                "127.0.0.0/8".into(),
            ];
            d.extend(self.public_names.iter().cloned());
            d
        } else {
            self.ca_permitted.clone()
        };
        v.dedup();
        v
    }

    pub fn cert_names(&self) -> Vec<String> {
        let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        for n in &self.public_names {
            if !names.contains(n) {
                names.push(n.clone());
            }
        }
        names
    }
}
