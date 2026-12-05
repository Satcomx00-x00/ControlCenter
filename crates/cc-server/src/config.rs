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
    /// Lifetime of an operator login, in hours.
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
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
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))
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
