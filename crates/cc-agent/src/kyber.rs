//! Finds the local Kyber controller and the address viewers should use.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    time::Duration,
};

use cc_proto::KyberStatus;

const DEFAULT_PORT: u16 = 8080;

fn candidate_configs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(windows) {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        v.push(PathBuf::from(pf).join("Kyber").join("kyber_config.toml"));
    } else {
        v.push(PathBuf::from("/opt/kyber/kyber_config.toml"));
        v.push(PathBuf::from("/etc/kyber/kyber_config.toml"));
        v.push(PathBuf::from("/usr/local/kyber/kyber_config.toml"));
        v.push(PathBuf::from(
            "/Applications/Kyber.app/Contents/Resources/kyber_config.toml",
        ));
    }
    v
}

fn controller_port(text: &str) -> u16 {
    toml::from_str::<toml::Table>(text)
        .ok()
        .and_then(|t| t.get("kycontroller")?.get("port")?.as_integer())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(DEFAULT_PORT)
}

/// 100.64.0.0/10: the CGNAT range NetBird and Tailscale hand out.
fn is_overlay(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// The machine's VPN address, if it has one.
pub fn vpn_address() -> Option<String> {
    let ifaces = if_addrs::get_if_addrs().ok()?;
    let v4 = |i: &if_addrs::Interface| match i.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    };
    ifaces
        .iter()
        .filter_map(|i| v4(i).filter(|ip| is_overlay(*ip)))
        .next()
        .or_else(|| {
            // Plain WireGuard: name the interface after it.
            ifaces
                .iter()
                .filter(|i| {
                    let n = i.name.to_ascii_lowercase();
                    n.starts_with("wg")
                        || n.contains("wireguard")
                        || n.starts_with("wt")
                        || n.contains("netbird")
                        || n.contains("tailscale")
                })
                .find_map(v4)
        })
        .map(|ip| ip.to_string())
}

/// The Kyber config file: the override from the agent state, or a standard location.
pub fn config_path(config_override: Option<&PathBuf>) -> Option<PathBuf> {
    match config_override {
        Some(p) => p.exists().then(|| p.clone()),
        None => candidate_configs().into_iter().find(|p| p.exists()),
    }
}

/// `config_override` and `host_override` come from the agent's state file.
/// `managed` / `setup_error` are filled in by the caller.
pub fn detect(
    config_override: Option<&PathBuf>,
    host_override: Option<&str>,
) -> Option<KyberStatus> {
    let path = config_path(config_override)?;
    let port = std::fs::read_to_string(&path)
        .map(|t| controller_port(&t))
        .unwrap_or(DEFAULT_PORT);
    let running = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    )
    .is_ok();
    Some(KyberStatus {
        port,
        running,
        public_host: host_override.map(str::to_string).or_else(vpn_address),
        managed: None,
        setup_error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_port() {
        assert_eq!(controller_port("[kycontroller]\nport = 443\n"), 443);
        assert_eq!(controller_port("[kycontroller]\n#port = 9\n"), DEFAULT_PORT);
        assert_eq!(controller_port("not toml ["), DEFAULT_PORT);
    }

    #[test]
    fn overlay_range() {
        assert!(is_overlay(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_overlay(Ipv4Addr::new(100, 127, 255, 1)));
        assert!(!is_overlay(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(!is_overlay(Ipv4Addr::new(192, 168, 1, 1)));
    }
}
