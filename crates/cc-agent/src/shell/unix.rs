//! Linux/macOS terminal: credentials checked with PAM (or /etc/shadow on musl),
//! then a login shell for that user in a PTY (`su - <user>` when the agent runs as root).

use std::{ffi::CStr, io, sync::Mutex};

use cc_proto::Credentials;
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

use super::{Pty, Spawned};

fn current_user() -> Option<String> {
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if pw.is_null() {
            return None;
        }
        Some(CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned())
    }
}

fn own_login_shell() -> CommandBuilder {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    let mut cmd = CommandBuilder::new(shell);
    cmd.arg("-l");
    if let Ok(home) = std::env::var("HOME") {
        cmd.cwd(home);
    }
    cmd
}

struct UnixPty {
    master: Mutex<Box<dyn MasterPty + Send>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    child: Mutex<Option<Box<dyn Child + Send + Sync>>>,
}

impl Pty for UnixPty {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        self.master
            .lock()
            .unwrap()
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(io::Error::other)
    }

    fn kill(&self) {
        let _ = self.killer.lock().unwrap().kill();
    }

    fn wait(&self) -> Option<u32> {
        let mut child = self.child.lock().unwrap().take()?;
        child.wait().ok().map(|s| s.exit_code())
    }
}

/// `creds = None` only with the `dev-shell` feature: run as the agent's own user.
pub fn spawn(creds: Option<&Credentials>, cols: u16, rows: u16) -> io::Result<Spawned> {
    let mut cmd = match creds {
        None => own_login_shell(),
        Some(creds) => {
            super::password_check(&creds.username, &creds.password)?;
            let is_root = unsafe { libc::geteuid() } == 0;
            if is_root {
                // Root needs no password for su; PAM already checked it.
                let mut cmd = CommandBuilder::new("su");
                cmd.args(["-", creds.username.as_str()]);
                cmd
            } else if current_user().as_deref() == Some(creds.username.as_str()) {
                own_login_shell()
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the agent must run as root to open shells for other users",
                ));
            }
        }
    };
    cmd.env("TERM", "xterm-256color");

    let pair = native_pty_system()
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(io::Error::other)?;
    let child = pair.slave.spawn_command(cmd).map_err(io::Error::other)?;
    drop(pair.slave);
    let reader = pair.master.try_clone_reader().map_err(io::Error::other)?;
    let writer = pair.master.take_writer().map_err(io::Error::other)?;
    let killer = child.clone_killer();
    Ok(Spawned {
        pty: Box::new(UnixPty {
            master: Mutex::new(pair.master),
            killer: Mutex::new(killer),
            child: Mutex::new(Some(child)),
        }),
        reader,
        writer,
    })
}
