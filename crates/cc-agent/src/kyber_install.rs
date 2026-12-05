//! Operator-requested Kyber install (Windows): download the server-pinned
//! installer, check its SHA-256, run it silently with OIDC (this server as
//! issuer) as the only login method, then let the normal Kyber setup add the
//! controller certificate and audience. No Basic account is ever created.

use std::{path::Path, time::Duration};

use anyhow::Context;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio_tungstenite::tungstenite::Message;

use crate::state::State;

const INSTALL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Downloads the installer into `dest`, checking size and SHA-256.
async fn download(
    state: &State,
    path: &str,
    dest: &Path,
    sha256: &str,
    size: u64,
) -> anyhow::Result<()> {
    let mut ws = crate::conn::connect_path(&state.server, &state.ca_fingerprint, path).await?;
    let mut file = tokio::fs::File::create(dest)
        .await
        .with_context(|| format!("creating {}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut got = 0u64;
    while let Some(frame) = ws.next().await {
        match frame? {
            Message::Binary(chunk) => {
                got += chunk.len() as u64;
                anyhow::ensure!(got <= size, "download is larger than announced");
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    file.flush().await?;
    drop(file);
    anyhow::ensure!(got == size, "download incomplete ({got} of {size} bytes)");
    let actual = hex::encode(hasher.finalize());
    anyhow::ensure!(
        actual.eq_ignore_ascii_case(sha256),
        "installer SHA-256 mismatch (got {actual})"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)] // one field per install-order value
pub async fn install(
    dir: &Path,
    version: &str,
    issuer: &str,
    client_id: &str,
    download_path: &str,
    sha256: &str,
    size: u64,
    progress: &(dyn Fn(Option<String>) + Send + Sync),
) -> anyhow::Result<()> {
    anyhow::ensure!(
        cfg!(windows),
        "automatic Kyber install is only available on Windows"
    );
    let mut state = State::load(dir)?;
    anyhow::ensure!(
        crate::kyber::config_path(state.kyber_config.as_ref()).is_none(),
        "Kyber is already installed"
    );

    progress(Some(format!("downloading Kyber {version}")));
    let installer = dir.join("kyber-installer.exe");
    download(&state, download_path, &installer, sha256, size).await?;

    if cfg!(feature = "dev-kyber") {
        let _ = tokio::fs::remove_file(&installer).await;
        anyhow::bail!("dev-kyber feature: installer {version} downloaded and verified, NOT run");
    }

    // Remember before running it: the Kyber setup that follows keeps Basic off.
    state.kyber_installed_by_agent = true;
    state.save(dir)?;

    progress(Some(format!("installing Kyber {version}")));
    // Switch syntax: kyber-installer windows/nsis/INSTALL.md ("Silent Installation").
    let mut child = tokio::process::Command::new(&installer)
        .args([
            "/S".to_string(),
            "/OIDC=1".to_string(),
            format!("/OIDCISSUER={issuer}"),
            format!("/OIDCCLIENTID={client_id}"),
            "/OIDCCLAIM=sub".to_string(),
            "/STARTMODE=service".to_string(),
        ])
        .kill_on_drop(true)
        .spawn()
        .context("starting the Kyber installer")?;
    let status = tokio::time::timeout(INSTALL_TIMEOUT, child.wait())
        .await
        .context("the Kyber installer did not finish within 15 minutes")??;
    let _ = tokio::fs::remove_file(&installer).await;
    anyhow::ensure!(status.success(), "the Kyber installer failed ({status})");
    anyhow::ensure!(
        crate::kyber::config_path(state.kyber_config.as_ref()).is_some(),
        "the installer finished but no kyber_config.toml was found"
    );
    tracing::info!(%version, "Kyber installed");
    Ok(())
}
