//! Linux/macOS terminal: credentials checked with PAM, then a login shell for
//! that user in a PTY (`su - <user>` when the agent runs as root).

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    io,
    sync::Mutex,
};

use cc_proto::Credentials;
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

use super::{Pty, Spawned};

// ----- minimal PAM bindings (Linux-PAM and OpenPAM agree on these) -----

const PAM_SUCCESS: c_int = 0;
const PAM_CONV_ERR: c_int = 19;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn = unsafe extern "C" fn(
    c_int,
    *mut *const PamMessage,
    *mut *mut PamResponse,
    *mut c_void,
) -> c_int;

#[repr(C)]
struct PamConv {
    conv: ConvFn,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const PamConv,
        pamh: *mut *mut c_void,
    ) -> c_int;
    fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut c_void, status: c_int) -> c_int;
}

struct ConvData {
    user: CString,
    password: CString,
}

/// Answers PAM prompts: password for hidden prompts, user name for visible ones.
unsafe extern "C" fn conversation(
    n: c_int,
    msgs: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    data: *mut c_void,
) -> c_int {
    unsafe {
        if n <= 0 || msgs.is_null() || resp.is_null() || data.is_null() {
            return PAM_CONV_ERR;
        }
        let data = &*(data as *const ConvData);
        // PAM frees the responses with free(): they must come from malloc.
        let out = libc::calloc(n as usize, std::mem::size_of::<PamResponse>()) as *mut PamResponse;
        if out.is_null() {
            return PAM_CONV_ERR;
        }
        for i in 0..n as usize {
            let msg = &**msgs.add(i);
            let answer = match msg.msg_style {
                PAM_PROMPT_ECHO_OFF => libc::strdup(data.password.as_ptr()),
                PAM_PROMPT_ECHO_ON => libc::strdup(data.user.as_ptr()),
                _ => std::ptr::null_mut(), // info / error text: no answer
            };
            (*out.add(i)).resp = answer;
        }
        *resp = out;
        PAM_SUCCESS
    }
}

fn pam_check(user: &str, password: &str) -> io::Result<()> {
    let data = ConvData {
        user: CString::new(user).map_err(io::Error::other)?,
        password: CString::new(password).map_err(io::Error::other)?,
    };
    let conv = PamConv {
        conv: conversation,
        appdata_ptr: &data as *const ConvData as *mut c_void,
    };
    let service = c"login";
    let mut handle = std::ptr::null_mut();
    unsafe {
        let rc = pam_start(service.as_ptr(), data.user.as_ptr(), &conv, &mut handle);
        if rc != PAM_SUCCESS {
            return Err(io::Error::other(format!("pam_start failed ({rc})")));
        }
        let mut rc = pam_authenticate(handle, 0);
        if rc == PAM_SUCCESS {
            rc = pam_acct_mgmt(handle, 0);
        }
        pam_end(handle, rc);
        if rc != PAM_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong username or password",
            ));
        }
    }
    Ok(())
}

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
            pam_check(&creds.username, &creds.password)?;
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
