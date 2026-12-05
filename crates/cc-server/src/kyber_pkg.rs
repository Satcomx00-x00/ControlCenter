//! The Kyber Windows installer, cached and pinned by the server.
//!
//! The installer is not code-signed and GitLab publishes no checksums, so an
//! admin approves one file (`cc-server kyber-fetch`): the server stores it with
//! its SHA-256, and agents download it from the server and check the hash.

use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Context;
use axum::{
    extract::{Path as UrlPath, State, WebSocketUpgrade, ws::Message},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AppState;

/// kyber/apps/kyber-installer on gitlab.com.
const GITLAB_PROJECT: &str = "78083474";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Installer {
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub file: String,
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("kyber")
}

pub fn load(data_dir: &Path) -> Option<Installer> {
    let text = fs::read_to_string(dir(data_dir).join("installer.toml")).ok()?;
    let inst: Installer = toml::from_str(&text).ok()?;
    dir(data_dir).join(&inst.file).exists().then_some(inst)
}

pub fn path(data_dir: &Path, inst: &Installer) -> PathBuf {
    dir(data_dir).join(&inst.file)
}

/// Copies `reader` into `dest`, returning (sha256 hex, size).
fn copy_hashing(mut reader: impl Read, dest: &Path) -> anyhow::Result<(String, u64)> {
    let mut out = fs::File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        size += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), size))
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Assets,
}
#[derive(Deserialize)]
struct Assets {
    links: Vec<Link>,
}
#[derive(Deserialize)]
struct Link {
    name: String,
    #[serde(default)]
    direct_asset_url: Option<String>,
    url: String,
}

/// Downloads (or copies `file`) into the cache. Returns the candidate, not yet approved.
pub fn fetch(
    data_dir: &Path,
    version: Option<&str>,
    file: Option<&Path>,
) -> anyhow::Result<(Installer, PathBuf)> {
    let d = dir(data_dir);
    fs::create_dir_all(&d)?;
    let staging = d.join("download.partial");

    let (version, sha256, size) = match file {
        Some(src) => {
            let version = version
                .context("--version is required with --file")?
                .to_string();
            let (sha, size) = copy_hashing(
                fs::File::open(src).with_context(|| format!("opening {}", src.display()))?,
                &staging,
            )?;
            (version, sha, size)
        }
        None => {
            let api = match version {
                Some(v) => {
                    format!("https://gitlab.com/api/v4/projects/{GITLAB_PROJECT}/releases/{v}")
                }
                None => format!(
                    "https://gitlab.com/api/v4/projects/{GITLAB_PROJECT}/releases/permalink/latest"
                ),
            };
            let release = ureq::get(&api)
                .call()
                .with_context(|| format!("GET {api}"))?
                .body_mut()
                .read_to_string()?;
            let release: Release = serde_json::from_str(&release)?;
            let link = release
                .assets
                .links
                .iter()
                .find(|l| l.name.starts_with("kyber-installer-win64-") && l.name.ends_with(".exe"))
                .with_context(|| {
                    format!("release {} has no Windows installer", release.tag_name)
                })?;
            let url = link
                .direct_asset_url
                .clone()
                .unwrap_or_else(|| link.url.clone());
            eprintln!("downloading {} ({url})", link.name);
            let mut resp = ureq::get(&url)
                .call()
                .with_context(|| format!("GET {url}"))?;
            let (sha, size) = copy_hashing(resp.body_mut().as_reader(), &staging)?;
            (release.tag_name, sha, size)
        }
    };
    anyhow::ensure!(
        size > 1_000_000,
        "the installer is suspiciously small ({size} bytes)"
    );
    let name: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c))
        .collect();
    let inst = Installer {
        file: format!("kyber-installer-win64-{name}.exe"),
        version,
        sha256,
        size,
    };
    Ok((inst, staging))
}

/// Makes a fetched candidate the pinned installer.
pub fn approve(data_dir: &Path, inst: &Installer, staging: &Path) -> anyhow::Result<()> {
    let d = dir(data_dir);
    fs::rename(staging, d.join(&inst.file))?;
    fs::write(d.join("installer.toml"), toml::to_string_pretty(inst)?)?;
    Ok(())
}

// ----- one-time download links for agents -----

#[derive(Clone, Default)]
pub struct Downloads(Arc<Mutex<HashMap<String, (PathBuf, i64)>>>);

impl Downloads {
    /// A single-use token, valid 10 minutes, for `file`.
    pub fn issue(&self, file: PathBuf) -> String {
        let token = crate::auth::random_secret();
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = crate::db::now();
        map.retain(|_, (_, exp)| *exp > now);
        map.insert(token.clone(), (file, now + 600));
        token
    }

    fn take(&self, token: &str) -> Option<PathBuf> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(token)
            .filter(|(_, exp)| *exp > crate::db::now())
            .map(|(p, _)| p)
    }
}

/// `GET /agent/download/{token}` (WebSocket): streams the file as binary frames,
/// then closes. The agent checks the SHA-256 it got with the install order.
pub async fn download(
    ws: WebSocketUpgrade,
    UrlPath(token): UrlPath<String>,
    State(state): State<AppState>,
) -> Response {
    let Some(file) = state.downloads.take(&token) else {
        return (StatusCode::NOT_FOUND, "unknown or expired download").into_response();
    };
    ws.on_upgrade(move |mut socket| async move {
        let res: anyhow::Result<()> = async {
            use tokio::io::AsyncReadExt;
            let mut f = tokio::fs::File::open(&file).await?;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                socket
                    .send(Message::Binary(buf[..n].to_vec().into()))
                    .await?;
            }
            socket.send(Message::Close(None)).await?;
            Ok(())
        }
        .await;
        if let Err(err) = res {
            tracing::warn!(%err, "installer download failed");
        }
    })
}
