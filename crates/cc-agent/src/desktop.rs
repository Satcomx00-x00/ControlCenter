//! Is there a graphical session Kyber could stream?

use cc_proto::DesktopState;

/// Returns the desktop state and the users with an interactive session.
pub fn detect() -> (DesktopState, Vec<String>) {
    imp::detect()
}

#[cfg(windows)]
mod imp {
    use std::ptr::null_mut;

    use cc_proto::DesktopState;
    use windows_sys::Win32::System::{
        Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW},
        RemoteDesktop::{
            WTS_CURRENT_SERVER_HANDLE, WTSFreeMemory, WTSGetActiveConsoleSessionId,
            WTSQuerySessionInformationW, WTSUserName,
        },
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn is_server_core() -> bool {
        let key = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        let value = wide("InstallationType");
        let mut buf = [0u16; 64];
        let mut len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return false;
        }
        let s = String::from_utf16_lossy(&buf[..(len as usize / 2).saturating_sub(1)]);
        s.eq_ignore_ascii_case("Server Core")
    }

    fn console_user() -> Option<String> {
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if session == u32::MAX {
            return None;
        }
        let mut buf = null_mut();
        let mut bytes = 0u32;
        let ok = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session,
                WTSUserName,
                &mut buf,
                &mut bytes,
            )
        };
        if ok == 0 || buf.is_null() {
            return None;
        }
        let len = (bytes as usize / 2).saturating_sub(1);
        let name = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(buf, len) });
        unsafe { WTSFreeMemory(buf.cast()) };
        (!name.trim_end_matches('\0').is_empty()).then(|| name.trim_end_matches('\0').to_string())
    }

    pub fn detect() -> (DesktopState, Vec<String>) {
        if is_server_core() {
            return (DesktopState::Headless, Vec::new());
        }
        // The Kyber service also captures the logon / lock screen (Secure Desktop).
        match console_user() {
            Some(user) => (
                DesktopState::Active {
                    kind: "windows".into(),
                },
                vec![user],
            ),
            None => (
                DesktopState::LoginScreen {
                    kind: "windows".into(),
                },
                Vec::new(),
            ),
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::process::Command;

    use cc_proto::DesktopState;

    fn run(cmd: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(cmd).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub fn detect() -> (DesktopState, Vec<String>) {
        let mut active: Option<String> = None;
        let mut greeter: Option<String> = None;
        let mut users = Vec::new();

        if let Some(list) = run("loginctl", &["list-sessions", "--no-legend"]) {
            for id in list.lines().filter_map(|l| l.split_whitespace().next()) {
                let Some(props) = run(
                    "loginctl",
                    &[
                        "show-session",
                        id,
                        "-p",
                        "Type",
                        "-p",
                        "Class",
                        "-p",
                        "State",
                        "-p",
                        "Name",
                    ],
                ) else {
                    continue;
                };
                let get = |k: &str| {
                    props
                        .lines()
                        .find_map(|l| l.strip_prefix(&format!("{k}=")))
                        .unwrap_or("")
                        .to_string()
                };
                let (ty, class, state, name) =
                    (get("Type"), get("Class"), get("State"), get("Name"));
                let graphical = ty == "x11" || ty == "wayland";
                if graphical && class == "user" && (state == "active" || state == "online") {
                    active.get_or_insert(ty.clone());
                    if !name.is_empty() && !users.contains(&name) {
                        users.push(name);
                    }
                } else if graphical && class == "greeter" {
                    greeter.get_or_insert(ty);
                }
            }
        }

        if let Some(kind) = active {
            return (DesktopState::Active { kind }, users);
        }
        if let Some(kind) = greeter {
            return (DesktopState::LoginScreen { kind }, users);
        }
        // No logind graphical session; an X server may still run (e.g. a kiosk).
        let x_running = std::fs::read_dir("/tmp/.X11-unix")
            .map(|d| d.count() > 0)
            .unwrap_or(false);
        if x_running {
            (DesktopState::LoginScreen { kind: "x11".into() }, users)
        } else {
            (DesktopState::Headless, users)
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::process::Command;

    use cc_proto::DesktopState;

    pub fn detect() -> (DesktopState, Vec<String>) {
        let console_user = Command::new("stat")
            .args(["-f", "%Su", "/dev/console"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        if !console_user.is_empty() && console_user != "root" {
            return (
                DesktopState::Active {
                    kind: "aqua".into(),
                },
                vec![console_user],
            );
        }
        let window_server = Command::new("pgrep")
            .args(["-x", "WindowServer"])
            .status()
            .is_ok_and(|s| s.success());
        if window_server {
            (
                DesktopState::LoginScreen {
                    kind: "aqua".into(),
                },
                Vec::new(),
            )
        } else {
            (DesktopState::Headless, Vec::new())
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use cc_proto::DesktopState;

    pub fn detect() -> (DesktopState, Vec<String>) {
        (DesktopState::Headless, Vec::new())
    }
}
