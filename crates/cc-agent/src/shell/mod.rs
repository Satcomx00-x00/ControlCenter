//! Terminal sessions: one PTY + process per session, bridged to the server.

#[cfg(all(unix, not(target_env = "musl")))]
mod pam;
#[cfg(all(unix, not(target_env = "musl")))]
pub(crate) use pam::check as password_check;
#[cfg(target_env = "musl")]
mod shadow;
#[cfg(target_env = "musl")]
pub(crate) use shadow::check as password_check;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub(crate) mod windows;

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    sync::Arc,
};

use cc_proto::{AgentMessage, Credentials, SessionId, b64};
use tokio::sync::mpsc;

const MAX_SESSIONS: usize = 16;

pub trait Pty: Send + Sync {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()>;
    fn kill(&self);
    /// Blocks until the process exits. Afterwards the reader reaches EOF.
    fn wait(&self) -> Option<u32>;
}

pub struct Spawned {
    pub pty: Box<dyn Pty>,
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
}

/// Rejects names that could be read as options or carry control characters.
pub(crate) fn validate_username(name: &str) -> io::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-@\\$".contains(c));
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid username",
        ))
    }
}

fn spawn(creds: &Credentials, cols: u16, rows: u16) -> io::Result<Spawned> {
    validate_username(&creds.username)?;
    #[cfg(feature = "dev-shell")]
    let creds: Option<&Credentials> = {
        tracing::warn!("dev-shell feature: opening a shell WITHOUT checking credentials");
        None
    };
    #[cfg(not(feature = "dev-shell"))]
    let creds = Some(creds);
    #[cfg(unix)]
    return unix::spawn(creds, cols, rows);
    #[cfg(windows)]
    return windows::spawn(creds, cols, rows);
}

enum Ctl {
    Input(Vec<u8>),
    Resize(u16, u16),
}

struct Session {
    ctl: mpsc::UnboundedSender<Ctl>,
    pty: Arc<dyn Pty>,
}

/// All terminal sessions of this connection.
pub struct Shells {
    sessions: HashMap<SessionId, Session>,
    out: mpsc::Sender<AgentMessage>,
    /// Session ids of finished sessions, so the map can be cleaned.
    done_tx: mpsc::UnboundedSender<SessionId>,
    done_rx: mpsc::UnboundedReceiver<SessionId>,
}

impl Shells {
    pub fn new(out: mpsc::Sender<AgentMessage>) -> Self {
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        Self {
            sessions: HashMap::new(),
            out,
            done_tx,
            done_rx,
        }
    }

    fn reap(&mut self) {
        while let Ok(id) = self.done_rx.try_recv() {
            self.sessions.remove(&id);
        }
    }

    pub async fn open(&mut self, session: SessionId, cols: u16, rows: u16, creds: Credentials) {
        self.reap();
        if self.sessions.len() >= MAX_SESSIONS {
            let _ = self
                .out
                .send(exit(
                    session,
                    None,
                    Some("too many open shells on this machine".into()),
                ))
                .await;
            return;
        }
        let user = creds.username.clone();
        // PAM / LogonUser block: keep them off the async runtime.
        let spawned = tokio::task::spawn_blocking(move || spawn(&creds, cols, rows)).await;
        let spawned = match spawned {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                tracing::warn!(%session, %user, %err, "shell refused");
                let _ = self
                    .out
                    .send(exit(session, None, Some(err.to_string())))
                    .await;
                return;
            }
            Err(err) => {
                let _ = self
                    .out
                    .send(exit(session, None, Some(format!("internal error: {err}"))))
                    .await;
                return;
            }
        };
        tracing::info!(%session, %user, "shell opened");
        let _ = self.out.send(AgentMessage::ShellOpened { session }).await;

        let Spawned {
            pty,
            mut reader,
            mut writer,
        } = spawned;
        let pty: Arc<dyn Pty> = Arc::from(pty);
        let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Ctl>();

        // Writer: input + resize, in order.
        let pty_w = pty.clone();
        std::thread::spawn(move || {
            while let Some(ctl) = ctl_rx.blocking_recv() {
                match ctl {
                    Ctl::Input(bytes) => {
                        if writer
                            .write_all(&bytes)
                            .and_then(|_| writer.flush())
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ctl::Resize(c, r) => {
                        let _ = pty_w.resize(c, r);
                    }
                }
            }
        });

        // Reader: PTY output -> server.
        let out = self.out.clone();
        let reader_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let msg = AgentMessage::ShellOutput {
                            session,
                            data: b64::encode(&buf[..n]),
                        };
                        if out.blocking_send(msg).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // Waiter: process exit -> drain output -> report exit.
        let out = self.out.clone();
        let done = self.done_tx.clone();
        let pty_wait = pty.clone();
        std::thread::spawn(move || {
            let code = pty_wait.wait();
            let _ = reader_thread.join();
            let _ = out.blocking_send(exit(session, code, None));
            let _ = done.send(session);
            tracing::info!(%session, ?code, "shell exited");
        });

        self.sessions.insert(session, Session { ctl: ctl_tx, pty });
    }

    pub fn input(&mut self, session: SessionId, data: &str) {
        if let (Some(s), Some(bytes)) = (self.sessions.get(&session), b64::decode(data)) {
            let _ = s.ctl.send(Ctl::Input(bytes));
        }
    }

    pub fn resize(&mut self, session: SessionId, cols: u16, rows: u16) {
        if let Some(s) = self.sessions.get(&session) {
            let _ = s.ctl.send(Ctl::Resize(cols, rows));
        }
    }

    pub fn close(&mut self, session: SessionId) {
        if let Some(s) = self.sessions.remove(&session) {
            s.pty.kill();
        }
    }

    /// Kills every shell (connection lost).
    pub fn close_all(&mut self) {
        for (_, s) in self.sessions.drain() {
            s.pty.kill();
        }
    }
}

impl Drop for Shells {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn exit(session: SessionId, code: Option<u32>, error: Option<String>) -> AgentMessage {
    AgentMessage::ShellExit {
        session,
        code,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::validate_username;

    #[test]
    fn usernames() {
        for ok in [
            "bob",
            "CORP\\bob",
            "bob@corp.example",
            "first.last",
            "svc_app$",
        ] {
            assert!(validate_username(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-c", "bob\nroot", "a;b", "a/b"] {
            assert!(validate_username(bad).is_err(), "{bad:?}");
        }
    }
}
