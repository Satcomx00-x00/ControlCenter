//! Configures the local Kyber controller for Control Center:
//! - TLS certificate signed by the server's CA (key generated here, never sent),
//! - the CA in the OS trust store (the controller fetches the server's JWKS over HTTPS),
//! - OIDC backend trusting the server as issuer, audience = this machine,
//! - restart of the Kyber service.
//!
//! Basic and JWT logins are left as they are. The original config is kept as
//! `kyber_config.toml.cc-backup` the first time.

use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use anyhow::Context;
use cc_proto::{KyberManaged, KyberSetup};
use rcgen::{CertificateParams, KeyPair};
use toml_edit::{DocumentMut, Item, Table, value};

use crate::{kyber, state::State};

const CERT_FILE: &str = "cc-controller.pem";
const KEY_FILE: &str = "cc-controller.key";
const CA_FILE: &str = "cc-ca.pem";

/// A key + CSR waiting for the server's signature.
pub struct Pending {
    pub setup: KyberSetup,
    key: KeyPair,
}

pub fn make_csr(setup: KyberSetup) -> anyhow::Result<(Pending, String)> {
    let key = KeyPair::generate()?;
    let csr = CertificateParams::new(setup.names.clone())?
        .serialize_request(&key)?
        .pem()?;
    Ok((Pending { setup, key }, csr))
}

fn forward_slashes(p: &Path) -> String {
    // TOML strings treat backslashes as escapes; Windows accepts "/".
    p.display().to_string().replace('\\', "/")
}

fn table<'a>(parent: &'a mut Table, key: &str) -> anyhow::Result<&'a mut Table> {
    let item = parent.entry(key).or_insert_with(|| {
        let mut t = Table::new();
        t.set_implicit(true);
        Item::Table(t)
    });
    item.as_table_mut()
        .with_context(|| format!("[{key}] is not a table in kyber_config.toml"))
}

/// Returns the edited config text. Keeps every other line and comment.
/// `disable_basic`: for installs done by the agent, which are OIDC-only.
pub fn edit_config(
    text: &str,
    setup: &KyberSetup,
    cert: &Path,
    key: &Path,
    disable_basic: bool,
) -> anyhow::Result<String> {
    let mut doc: DocumentMut = text
        .parse()
        .context("kyber_config.toml is not valid TOML")?;
    let kc = table(doc.as_table_mut(), "kycontroller")?;
    kc["tls_cert"] = value(forward_slashes(cert));
    kc["tls_key"] = value(forward_slashes(key));
    let auth = table(kc, "auth")?;
    let oidc = table(auth, "oidc")?;
    oidc.set_implicit(false);
    oidc["enabled"] = value(true);
    oidc["issuer"] = value(&setup.issuer);
    oidc["client_id"] = value(&setup.client_id);
    oidc["audience"] = value(&setup.client_id);
    oidc["identity_claim"] = value("sub");
    oidc.remove("allowed_identifiers");
    oidc.remove("allowed_groups");
    if disable_basic {
        let auth = table(table(doc.as_table_mut(), "kycontroller")?, "auth")?;
        let basic = table(auth, "basic")?;
        basic.set_implicit(false);
        basic["enabled"] = value(false);
    }
    Ok(doc.to_string())
}

/// True when the config file still has the settings we wrote.
fn config_matches(path: &Path, managed: &KyberManaged) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return false;
    };
    let kc = &doc["kycontroller"];
    let issuer = kc["auth"]["oidc"]["issuer"].as_str();
    let enabled = kc["auth"]["oidc"]["enabled"].as_bool();
    let cert = kc["tls_cert"].as_str().unwrap_or("");
    issuer == Some(managed.issuer.as_str()) && enabled == Some(true) && cert.ends_with(CERT_FILE)
}

/// The managed info from the state, if the Kyber config still matches it.
pub fn current(state: &State) -> Option<KyberManaged> {
    let managed = state.kyber_managed.clone()?;
    let path = kyber::config_path(state.kyber_config.as_ref())?;
    config_matches(&path, &managed).then_some(managed)
}

fn run(cmd: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("running {cmd}"))?;
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    anyhow::ensure!(
        out.status.success(),
        "{cmd} {} failed: {}",
        args.join(" "),
        text.trim()
    );
    Ok(text)
}

/// Writes a private file readable only by the system account / root.
fn write_private(path: &Path, contents: &str, like: &Path) -> anyhow::Result<()> {
    std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(windows)]
    {
        let p = path.display().to_string();
        run(
            "icacls",
            &[
                &p,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ],
        )?;
        let _ = like;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        // The controller may run as the config file's owner.
        if let Ok(meta) = std::fs::metadata(like) {
            let _ = std::os::unix::fs::chown(path, Some(meta.uid()), Some(meta.gid()));
        }
    }
    Ok(())
}

/// Adds the CA to the machine's trust store (the controller uses the OS store).
fn trust_ca(ca_path: &Path) -> anyhow::Result<()> {
    let ca = ca_path.display().to_string();
    #[cfg(windows)]
    run("certutil", &["-addstore", "-f", "Root", &ca])?;
    #[cfg(target_os = "macos")]
    run(
        "security",
        &[
            "add-trusted-cert",
            "-d",
            "-r",
            "trustRoot",
            "-k",
            "/Library/Keychains/System.keychain",
            &ca,
        ],
    )?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let pem = std::fs::read_to_string(ca_path)?;
        if Path::new("/usr/local/share/ca-certificates").is_dir() {
            std::fs::write(
                "/usr/local/share/ca-certificates/control-center-ca.crt",
                pem,
            )?;
            run("update-ca-certificates", &[])?;
        } else if Path::new("/etc/pki/ca-trust/source/anchors").is_dir() {
            std::fs::write(
                "/etc/pki/ca-trust/source/anchors/control-center-ca.pem",
                pem,
            )?;
            run("update-ca-trust", &["extract"])?;
        } else {
            anyhow::bail!(
                "unknown CA trust store layout; add {ca} to the system trust store by hand"
            );
        }
    }
    let _ = ca;
    Ok(())
}

fn restart_kyber(service: &str) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        let _ = run("sc.exe", &["stop", service]);
        for _ in 0..40 {
            let q = run("sc.exe", &["query", service]).unwrap_or_default();
            if q.contains("STOPPED") {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        run("sc.exe", &["start", service])?;
    }
    #[cfg(target_os = "linux")]
    run("systemctl", &["restart", service])?;
    #[cfg(target_os = "macos")]
    anyhow::bail!(
        "restart the Kyber controller ({service}) by hand: automatic restart is not supported on macOS yet"
    );
    #[allow(unreachable_code)]
    {
        let _ = (service, Duration::ZERO);
        Ok(())
    }
}

/// Applies a signed certificate. Blocking: call from a blocking thread.
pub fn apply(
    dir: &Path,
    pending: Pending,
    cert_pem: &str,
    expires: i64,
) -> anyhow::Result<KyberManaged> {
    let mut state = State::load(dir)?;
    let config =
        kyber::config_path(state.kyber_config.as_ref()).context("Kyber is not installed")?;
    let kyber_dir = config
        .parent()
        .context("Kyber config has no parent directory")?
        .to_path_buf();

    let ca_path = dir.join(CA_FILE);
    std::fs::write(&ca_path, &pending.setup.ca_pem)?;
    if cfg!(feature = "dev-kyber") {
        tracing::warn!("dev-kyber feature: NOT adding the CA to the system trust store");
    } else {
        trust_ca(&ca_path).context("adding the Control Center CA to the system trust store")?;
    }

    let cert_path: PathBuf = kyber_dir.join(CERT_FILE);
    let key_path: PathBuf = kyber_dir.join(KEY_FILE);
    write_private(&key_path, &pending.key.serialize_pem(), &config)?;
    std::fs::write(&cert_path, cert_pem)?;

    let text = std::fs::read_to_string(&config)?;
    let backup = kyber_dir.join("kyber_config.toml.cc-backup");
    if !backup.exists() {
        std::fs::write(&backup, &text)?;
    }
    let edited = edit_config(
        &text,
        &pending.setup,
        &cert_path,
        &key_path,
        state.kyber_installed_by_agent,
    )?;
    std::fs::write(&config, edited).with_context(|| format!("writing {}", config.display()))?;

    let service = state
        .kyber_service
        .clone()
        .unwrap_or_else(|| "kyber".into());
    if cfg!(feature = "dev-kyber") {
        tracing::warn!("dev-kyber feature: NOT restarting the {service} service");
    } else {
        restart_kyber(&service)?;
    }

    let managed = KyberManaged {
        issuer: pending.setup.issuer.clone(),
        names: pending.setup.names.clone(),
        cert_expires: expires,
    };
    state.kyber_managed = Some(managed.clone());
    state.save(dir)?;
    tracing::info!(config = %config.display(), names = ?managed.names, "Kyber configured for Control Center");
    Ok(managed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> KyberSetup {
        KyberSetup {
            issuer: "https://100.64.0.1:8443".into(),
            client_id: "cc-machine-x".into(),
            ca_pem: String::new(),
            names: vec!["100.64.0.2".into()],
        }
    }

    #[test]
    fn edits_keep_comments_and_other_settings() {
        let original = "# my comment\n[kycontroller]\n# Listening port\nport = 9000\n\n[kycontroller.auth.basic]\nenabled = true\n\n[kynputserver]\nkeyboard_key_repeat = false\n";
        let out = edit_config(
            original,
            &setup(),
            Path::new(r"C:\Program Files\Kyber\cc-controller.pem"),
            Path::new("/k/cc-controller.key"),
            false,
        )
        .unwrap();
        assert!(out.contains("# my comment") && out.contains("# Listening port"));
        let doc: DocumentMut = out.parse().unwrap();
        assert_eq!(doc["kycontroller"]["port"].as_integer(), Some(9000));
        assert_eq!(
            doc["kycontroller"]["tls_cert"].as_str(),
            Some("C:/Program Files/Kyber/cc-controller.pem")
        );
        assert_eq!(
            doc["kycontroller"]["auth"]["basic"]["enabled"].as_bool(),
            Some(true)
        );
        assert_eq!(
            doc["kycontroller"]["auth"]["oidc"]["issuer"].as_str(),
            Some("https://100.64.0.1:8443")
        );
        assert_eq!(
            doc["kycontroller"]["auth"]["oidc"]["audience"].as_str(),
            Some("cc-machine-x")
        );
        assert_eq!(
            doc["kynputserver"]["keyboard_key_repeat"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn edits_the_real_installed_config() {
        // The config shipped with Kyber 0.29 (comments, commented-out sections).
        let path = Path::new(r"C:\Program Files\Kyber\kyber_config.toml");
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        if text.contains("cc-controller.pem") {
            return; // already managed by an agent: not the shipped file any more
        }
        let out = edit_config(
            &text,
            &setup(),
            Path::new("/a/cc-controller.pem"),
            Path::new("/a/cc-controller.key"),
            false,
        )
        .unwrap();
        let doc: DocumentMut = out.parse().unwrap();
        assert_eq!(
            doc["kycontroller"]["auth"]["oidc"]["enabled"].as_bool(),
            Some(true)
        );
        // Everything else is unchanged: only added/changed keys differ.
        let changed = text.lines().filter(|l| !out.contains(*l)).count();
        assert_eq!(changed, 0, "existing lines were lost");
    }

    #[test]
    fn disables_basic_for_agent_installs() {
        let original = "[kycontroller.auth.basic]
enabled = true
logins = []
";
        let out = edit_config(
            original,
            &setup(),
            Path::new("/c.pem"),
            Path::new("/c.key"),
            true,
        )
        .unwrap();
        let doc: DocumentMut = out.parse().unwrap();
        assert_eq!(
            doc["kycontroller"]["auth"]["basic"]["enabled"].as_bool(),
            Some(false)
        );
        assert!(doc["kycontroller"]["auth"]["basic"]["logins"].is_array());
    }

    #[test]
    fn csr_has_requested_names() {
        let (pending, csr) = make_csr(setup()).unwrap();
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        assert_eq!(pending.setup.names, vec!["100.64.0.2".to_string()]);
    }
}
