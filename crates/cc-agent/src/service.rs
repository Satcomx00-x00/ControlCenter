//! `cc-agent install` / `uninstall`: copy the binary to a fixed system path and
//! register it as a boot service (Windows service, systemd, launchd).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::Context;

pub const SERVICE_NAME: &str = "cc-agent";

fn run(cmd: &str, args: &[&str]) -> anyhow::Result<()> {
    let status = Command::new(cmd)
        .args(args)
        .status()
        .with_context(|| format!("running {cmd}"))?;
    anyhow::ensure!(
        status.success(),
        "{cmd} {} failed ({status})",
        args.join(" ")
    );
    Ok(())
}

fn install_path() -> PathBuf {
    if cfg!(windows) {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        PathBuf::from(pf).join("ControlCenter").join("cc-agent.exe")
    } else {
        PathBuf::from("/usr/local/bin/cc-agent")
    }
}

/// Copies the running executable to the system location (if it is not already there).
fn copy_self() -> anyhow::Result<PathBuf> {
    let src = std::env::current_exe()?;
    let dst = install_path();
    if src != dst {
        if let Some(dir) = dst.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Replacing a running binary fails on Windows; stop the service first.
        std::fs::copy(&src, &dst).with_context(|| format!("copying to {}", dst.display()))?;
    }
    Ok(dst)
}

pub fn install(state_dir: &Path) -> anyhow::Result<()> {
    let _ = stop();
    let exe = copy_self()?;
    let dir = state_dir.display().to_string();
    let exe_s = exe.display().to_string();

    #[cfg(windows)]
    {
        // Only SYSTEM and Administrators may read the agent secret.
        run(
            "icacls",
            &[
                &dir,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        )?;
        let _ = Command::new("sc.exe")
            .args(["delete", SERVICE_NAME])
            .status();
        let bin_path = format!("\"{exe_s}\" service --dir \"{dir}\"");
        run(
            "sc.exe",
            &[
                "create",
                SERVICE_NAME,
                "binPath=",
                &bin_path,
                "start=",
                "auto",
                "DisplayName=",
                "Control Center Agent",
            ],
        )?;
        run(
            "sc.exe",
            &[
                "failure",
                SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/5000/restart/30000",
            ],
        )?;
        run("sc.exe", &["start", SERVICE_NAME])?;
    }

    #[cfg(target_os = "linux")]
    {
        let unit = format!(
            "[Unit]\nDescription=Control Center Agent\nAfter=network-online.target\nWants=network-online.target\n\n\
             [Service]\nExecStart={exe_s} run --dir {dir}\nRestart=always\nRestartSec=5\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        );
        std::fs::write("/etc/systemd/system/cc-agent.service", unit)?;
        run("systemctl", &["daemon-reload"])?;
        run("systemctl", &["enable", "--now", SERVICE_NAME])?;
    }

    #[cfg(target_os = "macos")]
    {
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.controlcenter.agent</string>
  <key>ProgramArguments</key><array><string>{exe_s}</string><string>run</string><string>--dir</string><string>{dir}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Library/Logs/cc-agent.log</string>
</dict></plist>
"#
        );
        let path = "/Library/LaunchDaemons/com.controlcenter.agent.plist";
        std::fs::write(path, plist)?;
        run("launchctl", &["bootstrap", "system", path])?;
    }

    let _ = (&dir, &exe_s);
    println!(
        "installed {} and started the {SERVICE_NAME} service",
        exe.display()
    );
    Ok(())
}

fn stop() -> anyhow::Result<()> {
    #[cfg(windows)]
    run("sc.exe", &["stop", SERVICE_NAME])?;
    #[cfg(target_os = "linux")]
    run("systemctl", &["stop", SERVICE_NAME])?;
    #[cfg(target_os = "macos")]
    run("launchctl", &["bootout", "system/com.controlcenter.agent"])?;
    Ok(())
}

pub fn uninstall() -> anyhow::Result<()> {
    let _ = stop();
    #[cfg(windows)]
    run("sc.exe", &["delete", SERVICE_NAME])?;
    #[cfg(target_os = "linux")]
    {
        let _ = run("systemctl", &["disable", SERVICE_NAME]);
        std::fs::remove_file("/etc/systemd/system/cc-agent.service").ok();
        let _ = run("systemctl", &["daemon-reload"]);
    }
    #[cfg(target_os = "macos")]
    std::fs::remove_file("/Library/LaunchDaemons/com.controlcenter.agent.plist").ok();
    println!("service removed; the state directory and binary were left in place");
    Ok(())
}

/// Windows service entry point (`cc-agent service`).
#[cfg(windows)]
pub mod win {
    use std::{ffi::OsString, path::PathBuf, sync::OnceLock, time::Duration};

    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    static DIR: OnceLock<PathBuf> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    pub fn run(dir: PathBuf) -> anyhow::Result<()> {
        let _ = DIR.set(dir);
        service_dispatcher::start(super::SERVICE_NAME, ffi_service_main)?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(err) = run_service() {
            tracing::error!("service failed: {err:#}");
        }
    }

    fn run_service() -> anyhow::Result<()> {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let mut stop_tx = Some(stop_tx);
        let handle =
            service_control_handler::register(super::SERVICE_NAME, move |ctl| match ctl {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Some(tx) = stop_tx.take() {
                        let _ = tx.send(());
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            })?;
        let status = |state, accept| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        };
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ))?;

        let dir = DIR.get().cloned().unwrap_or_else(crate::state::default_dir);
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async {
            tokio::select! {
                r = crate::conn::run_forever(dir) => { if let Err(e) = r { tracing::error!("{e:#}"); } }
                _ = stop_rx => {}
            }
        });
        rt.shutdown_timeout(Duration::from_secs(2));
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        Ok(())
    }
}
