//! File sessions: a file browser running as an OS user.
//!
//! Each session has one worker that holds the user's identity, so the OS
//! enforces that user's permissions:
//! - Unix, agent running as root: a `cc-agent files-worker` child process with
//!   the user's uid/gid/groups (JSON lines over stdin/stdout);
//! - Windows: a thread impersonating the user's logon token;
//! - the agent's own user (or `dev-shell`): a plain thread.
//!
//! Requests of one session run one after the other.

pub mod ops;

use std::{collections::HashMap, io, sync::mpsc as std_mpsc};

use cc_proto::{AgentMessage, Credentials, FileOp, FileReply, SessionId};
use tokio::sync::mpsc;

#[cfg(windows)]
use crate::shell::windows as shell_windows;

const MAX_SESSIONS: usize = 16;

type Requests = std_mpsc::Receiver<(u32, FileOp)>;

/// Sends one reply to the server; false when the connection is gone.
fn reply(out: &mpsc::Sender<AgentMessage>, session: SessionId, id: u32, reply: FileReply) -> bool {
    out.blocking_send(AgentMessage::FileReply { session, id, reply })
        .is_ok()
}

/// Runs requests in this thread, with the identity it already has.
fn serve_in_thread(
    ctx: &ops::Context,
    rx: &Requests,
    out: &mpsc::Sender<AgentMessage>,
    session: SessionId,
) {
    while let Ok((id, op)) = rx.recv() {
        if !reply(out, session, id, ops::run(ctx, &op)) {
            break;
        }
    }
}

/// Tells `start` that the worker can serve requests (or why it cannot).
pub struct Ready(std_mpsc::Sender<io::Result<()>>);

impl Ready {
    fn ok(&self) {
        let _ = self.0.send(Ok(()));
    }
}

/// Starts the worker thread for a session. `serve` sets up the user's identity,
/// calls `ready.ok()`, then serves requests until the session closes. An error
/// before `ready.ok()` is returned to the operator.
fn start(
    session: SessionId,
    out: mpsc::Sender<AgentMessage>,
    serve: impl FnOnce(&Requests, &mpsc::Sender<AgentMessage>, &Ready) -> io::Result<()>
    + Send
    + 'static,
) -> io::Result<std_mpsc::Sender<(u32, FileOp)>> {
    let (tx, rx) = std_mpsc::channel();
    let (ready_tx, ready_rx) = std_mpsc::channel::<io::Result<()>>();
    std::thread::Builder::new()
        .name(format!("files-{session}"))
        .spawn(move || {
            let ready = Ready(ready_tx);
            if let Err(err) = serve(&rx, &out, &ready) {
                // Ignored if the worker was already running.
                let _ = ready.0.send(Err(err));
            }
        })?;
    ready_rx
        .recv()
        .unwrap_or_else(|_| Err(io::Error::other("file worker died")))?;
    Ok(tx)
}

/// Opens the worker for `creds` (blocking: checks the password).
///
/// With the `dev-shell` feature the password is not checked. On Unix the
/// identity switch still happens when the agent runs as root (so tests cover
/// the privilege drop); otherwise the session runs as the agent's own user.
fn open_worker(
    session: SessionId,
    creds: Credentials,
    out: mpsc::Sender<AgentMessage>,
) -> io::Result<std_mpsc::Sender<(u32, FileOp)>> {
    crate::shell::validate_username(&creds.username)?;
    let dev = cfg!(feature = "dev-shell");
    if dev {
        tracing::warn!("dev-shell feature: opening files WITHOUT checking credentials");
    }
    let as_self = move |rx: &Requests, out: &mpsc::Sender<AgentMessage>, ready: &Ready| {
        let ctx = own_context();
        ready.ok();
        serve_in_thread(&ctx, rx, out, session);
        Ok(())
    };
    #[cfg(windows)]
    {
        if dev {
            return start(session, out, as_self);
        }
        let token = shell_windows::logon(&creds)?;
        drop(creds);
        start(session, out, move |rx, out, ready| {
            windows::serve_impersonated(token, rx, out, ready, session)
        })
    }
    #[cfg(unix)]
    {
        if !dev {
            crate::shell::password_check(&creds.username, &creds.password)?;
        }
        if unsafe { libc::geteuid() } == 0 {
            let user = creds.username.clone();
            drop(creds);
            start(session, out, move |rx, out, ready| {
                unix::serve_in_child(&user, rx, out, ready, session)
            })
        } else if dev || unix::current_user().as_deref() == Some(creds.username.as_str()) {
            start(session, out, as_self)
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the agent must run as root to open files for other users",
            ))
        }
    }
}

/// Context of the agent's own user.
#[allow(dead_code)]
fn own_context() -> ops::Context {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| roots().first().cloned().unwrap_or_default());
    ops::Context {
        home,
        roots: roots(),
    }
}

/// Filesystem roots: drives on Windows, `/` elsewhere.
fn roots() -> Vec<String> {
    #[cfg(windows)]
    {
        let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
        (0..26u8)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| format!("{}:\\", (b'A' + i) as char))
            .collect()
    }
    #[cfg(unix)]
    {
        vec!["/".into()]
    }
}

/// `cc-agent files-worker`: started by the agent (as root) with the user's
/// identity already set. Reads `FileOp` JSON lines, writes `FileReply` lines.
#[cfg(unix)]
pub fn worker_main() -> anyhow::Result<()> {
    use std::io::{BufRead, Write};
    let ctx = own_context();
    let stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    for line in stdin.lines() {
        let line = line?;
        let reply = match serde_json::from_str::<FileOp>(&line) {
            Ok(op) => ops::run(&ctx, &op),
            Err(err) => FileReply::Error {
                message: format!("bad request: {err}"),
            },
        };
        serde_json::to_writer(&mut stdout, &reply)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(unix)]
mod unix {
    use std::{
        ffi::{CStr, CString},
        io::{self, BufRead, BufReader, Write},
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };

    use cc_proto::{AgentMessage, FileReply, SessionId};
    use tokio::sync::mpsc;

    use super::{Ready, Requests, reply};

    pub fn current_user() -> Option<String> {
        unsafe {
            let pw = libc::getpwuid(libc::geteuid());
            (!pw.is_null()).then(|| CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned())
        }
    }

    struct Account {
        uid: libc::uid_t,
        gid: libc::gid_t,
        groups: Vec<libc::gid_t>,
        home: String,
    }

    fn account(user: &str) -> io::Result<Account> {
        let name = CString::new(user).map_err(|_| io::Error::other("invalid username"))?;
        unsafe {
            let pw = libc::getpwnam(name.as_ptr());
            if pw.is_null() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "unknown user"));
            }
            let (uid, gid) = ((*pw).pw_uid, (*pw).pw_gid);
            let home = CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned();
            let mut n: libc::c_int = 64;
            let mut groups: Vec<libc::gid_t>;
            loop {
                groups = vec![0; n as usize];
                #[cfg(target_os = "macos")]
                let r = libc::getgrouplist(
                    name.as_ptr(),
                    gid as libc::c_int,
                    groups.as_mut_ptr().cast(),
                    &mut n,
                );
                #[cfg(not(target_os = "macos"))]
                let r = libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut n);
                if r >= 0 {
                    groups.truncate(n as usize);
                    break;
                }
                if n as usize <= groups.len() {
                    n = (groups.len() * 2) as libc::c_int;
                }
                if n > 65536 {
                    return Err(io::Error::other("too many groups"));
                }
            }
            Ok(Account {
                uid,
                gid,
                groups,
                home,
            })
        }
    }

    /// Runs the session's requests in a child process with the user's identity.
    pub fn serve_in_child(
        user: &str,
        rx: &Requests,
        out: &mpsc::Sender<AgentMessage>,
        ready: &Ready,
        session: SessionId,
    ) -> io::Result<()> {
        let acct = account(user)?;
        let (uid, gid, groups) = (acct.uid, acct.gid, acct.groups.clone());
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("files-worker")
            .env_clear()
            .env("HOME", &acct.home)
            .env("USER", user)
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe syscalls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let mut stdin = child.stdin.take().expect("piped");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped"));
        ready.ok();
        let mut line = String::new();
        while let Ok((id, op)) = rx.recv() {
            let res = (|| -> io::Result<FileReply> {
                serde_json::to_writer(&mut stdin, &op)?;
                stdin.write_all(b"\n")?;
                stdin.flush()?;
                line.clear();
                if stdout.read_line(&mut line)? == 0 {
                    return Err(io::Error::other("file worker exited"));
                }
                Ok(serde_json::from_str(&line)?)
            })();
            let r = res.unwrap_or_else(|e| FileReply::Error {
                message: e.to_string(),
            });
            if !reply(out, session, id, r) {
                break;
            }
        }
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        Ok(())
    }
}

#[cfg_attr(feature = "dev-shell", allow(dead_code))]
#[cfg(windows)]
mod windows {
    use std::{io, ptr::null_mut};

    use cc_proto::{AgentMessage, SessionId};
    use tokio::sync::mpsc;
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{
            GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf, SecurityImpersonation,
            TOKEN_QUERY, TokenImpersonationLevel,
        },
        System::Threading::{GetCurrentThread, OpenThreadToken},
        UI::Shell::GetUserProfileDirectoryW,
    };

    use super::{Ready, Requests, ops, roots, serve_in_thread};
    use crate::shell::windows::Handle;

    fn profile_dir(token: HANDLE) -> Option<String> {
        let mut len = 0u32;
        unsafe { GetUserProfileDirectoryW(token, null_mut(), &mut len) };
        let mut buf = vec![0u16; len as usize];
        if unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut len) } == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(
            &buf[..len.saturating_sub(1) as usize],
        ))
    }

    /// True when this thread really acts as the user (not merely identifies
    /// as them, which is what a process without SeImpersonatePrivilege gets).
    fn can_act_as_user() -> bool {
        let mut t: HANDLE = null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut t) } == 0 {
            return false;
        }
        let t = Handle(t);
        let mut level: i32 = 0;
        let mut len = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                t.0,
                TokenImpersonationLevel,
                (&mut level as *mut i32).cast(),
                4,
                &mut len,
            )
        };
        ok != 0 && level >= SecurityImpersonation
    }

    pub fn serve_impersonated(
        token: Handle,
        rx: &Requests,
        out: &mpsc::Sender<AgentMessage>,
        ready: &Ready,
        session: SessionId,
    ) -> io::Result<()> {
        let home = profile_dir(token.0);
        if unsafe { ImpersonateLoggedOnUser(token.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = if can_act_as_user() {
            let roots = roots();
            let home = home.unwrap_or_else(|| roots.first().cloned().unwrap_or_default());
            ready.ok();
            serve_in_thread(&ops::Context { home, roots }, rx, out, session);
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the agent must run as the system service to open files for other users",
            ))
        };
        unsafe { RevertToSelf() };
        result
    }
}

/// All file sessions of this connection.
pub struct Files {
    sessions: HashMap<SessionId, std_mpsc::Sender<(u32, FileOp)>>,
    out: mpsc::Sender<AgentMessage>,
}

impl Files {
    pub fn new(out: mpsc::Sender<AgentMessage>) -> Self {
        Self {
            sessions: HashMap::new(),
            out,
        }
    }

    pub async fn open(&mut self, session: SessionId, creds: Credentials) {
        if self.sessions.len() >= MAX_SESSIONS {
            let _ = self
                .out
                .send(AgentMessage::FilesClosed {
                    session,
                    error: Some("too many file sessions on this machine".into()),
                })
                .await;
            return;
        }
        let user = creds.username.clone();
        let out = self.out.clone();
        let res = tokio::task::spawn_blocking(move || open_worker(session, creds, out)).await;
        let msg = match res {
            Ok(Ok(tx)) => {
                self.sessions.insert(session, tx);
                AgentMessage::FilesOpened { session }
            }
            Ok(Err(err)) => {
                tracing::warn!(%session, %user, %err, "file session refused");
                AgentMessage::FilesClosed {
                    session,
                    error: Some(err.to_string()),
                }
            }
            Err(err) => AgentMessage::FilesClosed {
                session,
                error: Some(format!("internal error: {err}")),
            },
        };
        let _ = self.out.send(msg).await;
    }

    pub async fn request(&mut self, session: SessionId, id: u32, op: FileOp) {
        let alive = self
            .sessions
            .get(&session)
            .is_some_and(|tx| tx.send((id, op)).is_ok());
        if !alive {
            self.sessions.remove(&session);
            let _ = self
                .out
                .send(AgentMessage::FilesClosed {
                    session,
                    error: Some("file session ended".into()),
                })
                .await;
        }
    }

    pub fn close(&mut self, session: SessionId) {
        // Dropping the sender ends the worker (and its child process).
        self.sessions.remove(&session);
    }

    pub fn close_all(&mut self) {
        self.sessions.clear();
    }
}
