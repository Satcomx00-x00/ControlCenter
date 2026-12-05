//! Self-update: the server pins a version and hands out a one-time download
//! link; the agent checks the minisign signature (key built into the binary,
//! comment `cc-agent <version> <target>`), swaps its binary and restarts.

use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

use anyhow::Context;

use crate::state::State;

/// The agent version (`CC_AGENT_VERSION` at build time overrides it, for tests).
pub const VERSION: &str = match option_env!("CC_AGENT_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// Rust target triple this binary was built for (set by build.rs).
pub const TARGET: &str = env!("CC_TARGET");

/// Path of the running binary, read at startup: once the file is replaced,
/// Linux reports it as "... (deleted)".
static EXE: OnceLock<PathBuf> = OnceLock::new();

/// Set when running under the Windows service manager.
#[cfg(windows)]
pub static AS_SERVICE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Records the binary path and removes the leftover of a previous update.
pub fn init() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(old_path(&exe));
        let _ = std::fs::remove_file(new_path(&exe));
        let _ = EXE.set(exe);
    }
}

fn exe() -> anyhow::Result<&'static PathBuf> {
    EXE.get().context("binary path unknown")
}

fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.file_stem().unwrap_or_default().to_os_string();
    name.push(suffix);
    if let Some(ext) = exe.extension() {
        name.push(".");
        name.push(ext);
    }
    exe.with_file_name(name)
}

fn new_path(exe: &Path) -> PathBuf {
    sibling(exe, ".new")
}

fn old_path(exe: &Path) -> PathBuf {
    sibling(exe, ".old")
}

/// Downloads, verifies and installs `version`. On success it does not return:
/// the process restarts with the new binary.
pub async fn apply(
    dir: &Path,
    version: &str,
    size: u64,
    signature: &str,
    download_path: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(version != VERSION, "already running {version}");
    let state = State::load(dir)?;
    let exe = exe()?;
    let new = new_path(exe);
    crate::conn::download(&state, download_path, &new, size).await?;

    let data = tokio::fs::read(&new).await?;
    let comment = cc_proto::release::agent_comment(version, TARGET);
    if let Err(err) = cc_proto::release::verify(&data, signature, &comment) {
        let _ = tokio::fs::remove_file(&new).await;
        anyhow::bail!("refusing the update: {err}");
    }
    drop(data);
    tracing::info!(%version, "update verified, installing");
    install(exe, &new)?;
    restart(exe)
}

/// Puts `new` in place of `exe`.
fn install(exe: &Path, new: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(new, std::fs::Permissions::from_mode(0o755))?;
        // Atomic: the running process keeps its (now unlinked) file.
        std::fs::rename(new, exe).context("replacing the agent binary")?;
    }
    #[cfg(windows)]
    {
        // A running .exe cannot be overwritten but can be renamed.
        let old = old_path(exe);
        let _ = std::fs::remove_file(&old);
        std::fs::rename(exe, &old).context("moving the running binary aside")?;
        if let Err(err) = std::fs::rename(new, exe) {
            let _ = std::fs::rename(&old, exe);
            return Err(err).context("installing the new binary");
        }
    }
    Ok(())
}

/// Starts the new binary in place of this process.
fn restart(exe: &Path) -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Same pid: systemd / launchd see no restart at all.
        let err = std::process::Command::new(exe).args(&args).exec();
        Err(err).context("starting the new binary")
    }
    #[cfg(windows)]
    {
        if AS_SERVICE.load(std::sync::atomic::Ordering::Relaxed) {
            // Exit without reporting "stopped": the service manager's
            // failure actions start the service again, with the new file.
            tracing::info!("exiting so that the service manager restarts the new binary");
            std::process::exit(1);
        }
        std::process::Command::new(exe)
            .args(&args)
            .spawn()
            .context("starting the new binary")?;
        std::process::exit(0);
    }
}
