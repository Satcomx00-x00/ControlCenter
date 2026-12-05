//! Agent updates: the admin pins a release (`cc-server agent-fetch VERSION`);
//! the server downloads the signed update binaries once, checks them, and
//! offers them to agents running another version.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Context;
use cc_proto::{AgentId, ServerMessage, release};
use serde::{Deserialize, Serialize};

use crate::AppState;

/// Retry an update for the same agent and version after this long.
const RETRY_SECS: i64 = 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pinned {
    pub version: String,
    /// Targets available in this release, with their file size.
    pub targets: HashMap<String, u64>,
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("agents")
}

fn version_dir(data_dir: &Path, version: &str) -> PathBuf {
    dir(data_dir).join(version)
}

pub fn load(data_dir: &Path) -> Option<Pinned> {
    toml::from_str(&fs::read_to_string(dir(data_dir).join("pinned.toml")).ok()?).ok()
}

pub fn unpin(data_dir: &Path) -> anyhow::Result<()> {
    match fs::remove_file(dir(data_dir).join("pinned.toml")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+_".contains(c))
}

/// Gets `name` from the local `from` directory or the GitHub release `v<version>`.
/// `Ok(None)` when the release has no such asset.
fn get(version: &str, name: &str, from: Option<&Path>) -> anyhow::Result<Option<Vec<u8>>> {
    if let Some(from) = from {
        let p = from.join(name);
        return if p.exists() {
            Ok(Some(fs::read(&p)?))
        } else {
            Ok(None)
        };
    }
    let url = format!("{}/v{version}/{name}", release::RELEASES_URL);
    match ureq::get(&url).call() {
        Ok(mut resp) => Ok(Some(
            resp.body_mut()
                .with_config()
                .limit(256 << 20)
                .read_to_vec()?,
        )),
        Err(ureq::Error::StatusCode(404)) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("GET {url}")),
    }
}

/// Downloads and verifies every target of `version`, stores them and returns
/// the result (not pinned yet). `key` overrides the release key (tests only).
pub fn fetch(
    data_dir: &Path,
    version: &str,
    from: Option<&Path>,
    key: Option<&str>,
) -> anyhow::Result<Pinned> {
    anyhow::ensure!(valid_version(version), "invalid version {version:?}");
    let out = version_dir(data_dir, version);
    fs::create_dir_all(&out)?;
    let mut targets = HashMap::new();
    for target in release::AGENT_TARGETS {
        let name = release::update_asset(target);
        let Some(bin) = get(version, &name, from)? else {
            eprintln!("  {target}: not in this release");
            continue;
        };
        let sig = get(version, &format!("{name}.minisig"), from)?
            .with_context(|| format!("{name} has no .minisig"))?;
        let sig = String::from_utf8(sig).context("signature is not text")?;
        let comment = release::agent_comment(version, target);
        release::verify_with(key.unwrap_or(release::PUBLIC_KEY), &bin, &sig, &comment)
            .map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
        fs::write(out.join(&name), &bin)?;
        fs::write(out.join(format!("{name}.minisig")), &sig)?;
        eprintln!("  {target}: {} bytes, signature ok", bin.len());
        targets.insert(target.to_string(), bin.len() as u64);
    }
    anyhow::ensure!(
        !targets.is_empty(),
        "release {version} has no agent update files"
    );
    Ok(Pinned {
        version: version.to_string(),
        targets,
    })
}

pub fn pin(data_dir: &Path, pinned: &Pinned) -> anyhow::Result<()> {
    fs::write(
        dir(data_dir).join("pinned.toml"),
        toml::to_string_pretty(pinned)?,
    )?;
    Ok(())
}

/// When each agent was last offered which version.
#[derive(Clone, Default)]
pub struct Attempts(Arc<Mutex<HashMap<AgentId, (String, i64)>>>);

/// The update message for an agent, if it runs another version than the
/// pinned one and the release has its target. Each agent is offered the same
/// version at most once an hour (a failing update does not loop).
pub fn offer(
    state: &AppState,
    agent: AgentId,
    info: &cc_proto::MachineInfo,
) -> Option<ServerMessage> {
    let pinned = load(&state.config.data_dir)?;
    if pinned.version == info.agent_version {
        return None;
    }
    let Some(&size) = pinned.targets.get(&info.target) else {
        tracing::debug!(%agent, target = %info.target, "no update file for this target");
        return None;
    };
    {
        let mut attempts = state
            .update_attempts
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = crate::db::now();
        if let Some((v, at)) = attempts.get(&agent)
            && *v == pinned.version
            && now - at < RETRY_SECS
        {
            return None;
        }
        attempts.insert(agent, (pinned.version.clone(), now));
    }
    let base = version_dir(&state.config.data_dir, &pinned.version)
        .join(release::update_asset(&info.target));
    let signature = fs::read_to_string(base.with_extension("bin.minisig")).ok()?;
    let token = state.downloads.issue(base);
    state.db.audit(
        "server",
        "agent.update",
        Some(&agent.to_string()),
        Some(&format!("{} -> {}", info.agent_version, pinned.version)),
    );
    Some(ServerMessage::AgentUpdate {
        version: pinned.version,
        size,
        signature,
        download_path: format!("/agent/download/{token}"),
    })
}
