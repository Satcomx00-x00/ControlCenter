//! Windows terminal: ConPTY + a process started with the token of the user
//! whose credentials the operator typed (LogonUserW).
//!
//! As a service (LocalSystem) the agent uses CreateProcessAsUserW. When it runs
//! as a normal user, that call lacks privileges; if the credentials are for
//! that same user we fall back to CreateProcessW, otherwise we refuse.

use std::{
    ffi::c_void,
    fs::File,
    io,
    mem::{size_of, zeroed},
    os::windows::io::FromRawHandle,
    ptr::{null, null_mut},
    sync::Mutex,
};

use cc_proto::Credentials;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_PRIVILEGE_NOT_HELD, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0,
    },
    Security::{
        EqualSid, GetTokenInformation, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
        LogonUserW, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::{
        Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole},
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        Pipes::CreatePipe,
        Threading::{
            CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
            UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
    UI::Shell::{GetUserProfileDirectoryW, LoadUserProfileW, PROFILEINFOW, UnloadUserProfile},
};

use super::{Pty, Spawned};

/// Owned kernel handle, closed on drop.
pub(crate) struct Handle(pub(crate) HANDLE);
// SAFETY: kernel handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn into_raw(h: Handle) -> HANDLE {
    let raw = h.0;
    std::mem::forget(h);
    raw
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(what: &str) -> io::Error {
    let err = io::Error::last_os_error();
    io::Error::new(err.kind(), format!("{what}: {err}"))
}

fn coord(cols: u16, rows: u16) -> COORD {
    COORD {
        X: cols.max(1) as i16,
        Y: rows.max(1) as i16,
    }
}

/// Splits `DOMAIN\user` / `user@domain` / `user` into (user, domain).
fn split_user(username: &str) -> (String, Option<String>) {
    if let Some((domain, user)) = username.split_once('\\') {
        (user.to_string(), Some(domain.to_string()))
    } else if username.contains('@') {
        (username.to_string(), None) // UPN: domain must be NULL
    } else {
        (username.to_string(), Some(".".to_string()))
    }
}

pub(crate) fn logon(creds: &Credentials) -> io::Result<Handle> {
    let (user, domain) = split_user(&creds.username);
    let user_w = wide(&user);
    let domain_w = domain.as_deref().map(wide);
    let mut password_w = wide(&creds.password);
    let mut token: HANDLE = null_mut();
    let ok = unsafe {
        LogonUserW(
            user_w.as_ptr(),
            domain_w.as_ref().map_or(null(), |d| d.as_ptr()),
            password_w.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    password_w.iter_mut().for_each(|c| *c = 0);
    if ok == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong username or password",
        ));
    }
    Ok(Handle(token))
}

/// TOKEN_USER buffer for a token.
fn token_user(token: HANDLE) -> io::Result<Vec<u8>> {
    let mut len = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len) };
    let mut buf = vec![0u8; len as usize];
    if unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0
    {
        return Err(last_error("GetTokenInformation"));
    }
    Ok(buf)
}

fn same_user_as_self(token: HANDLE) -> bool {
    let mut own: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own) } == 0 {
        return false;
    }
    let own = Handle(own);
    match (token_user(token), token_user(own.0)) {
        (Ok(a), Ok(b)) => unsafe {
            let a = &*(a.as_ptr() as *const TOKEN_USER);
            let b = &*(b.as_ptr() as *const TOKEN_USER);
            EqualSid(a.User.Sid, b.User.Sid) != 0
        },
        _ => false,
    }
}

fn shell_command() -> Vec<u16> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    wide(&format!(
        r#""{root}\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo"#
    ))
}

struct WinPty {
    hpcon: Mutex<Option<HPCON>>,
    process: Handle,
    /// User token and loaded profile, released when the shell ends.
    profile: Mutex<Option<(Handle, usize)>>, // (token, HKEY of the loaded profile)
}

impl Pty for WinPty {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        if let Some(h) = *self.hpcon.lock().unwrap() {
            let hr = unsafe { ResizePseudoConsole(h, coord(cols, rows)) };
            if hr < 0 {
                return Err(io::Error::other(format!("ResizePseudoConsole: 0x{hr:08x}")));
            }
        }
        Ok(())
    }

    fn kill(&self) {
        unsafe { TerminateProcess(self.process.0, 1) };
    }

    fn wait(&self) -> Option<u32> {
        let code = unsafe {
            if WaitForSingleObject(self.process.0, INFINITE) != WAIT_OBJECT_0 {
                None
            } else {
                let mut code = 0u32;
                (GetExitCodeProcess(self.process.0, &mut code) != 0).then_some(code)
            }
        };
        // Closing the pseudo console ends the output pipe, so the reader sees EOF.
        if let Some(h) = self.hpcon.lock().unwrap().take() {
            unsafe { ClosePseudoConsole(h) };
        }
        if let Some((token, hprofile)) = self.profile.lock().unwrap().take() {
            if hprofile != 0 {
                unsafe { UnloadUserProfile(token.0, hprofile as HANDLE) };
            }
        }
        code
    }
}

/// `creds = None` only with the `dev-shell` feature: run as the agent's own user.
pub fn spawn(creds: Option<&Credentials>, cols: u16, rows: u16) -> io::Result<Spawned> {
    let token = creds.map(logon).transpose()?;

    // Load the profile (HKCU, %USERPROFILE%) and build the user's environment.
    let mut hprofile: HANDLE = null_mut();
    let mut env: *mut c_void = null_mut();
    let mut cwd: Vec<u16> = Vec::new();
    if let (Some(token), Some(creds)) = (&token, creds) {
        let (user, _) = split_user(&creds.username);
        let mut user_w = wide(&user);
        let mut info: PROFILEINFOW = unsafe { zeroed() };
        info.dwSize = size_of::<PROFILEINFOW>() as u32;
        info.lpUserName = user_w.as_mut_ptr();
        // Fails without SeRestorePrivilege (not running as a service): not fatal.
        if unsafe { LoadUserProfileW(token.0, &mut info) } != 0 {
            hprofile = info.hProfile;
        }
        unsafe { CreateEnvironmentBlock(&mut env, token.0, 0) };
        let mut len = 260u32;
        let mut buf = vec![0u16; len as usize];
        if unsafe { GetUserProfileDirectoryW(token.0, buf.as_mut_ptr(), &mut len) } != 0 {
            buf.truncate(len as usize);
            if buf.last() != Some(&0) {
                buf.push(0);
            }
            cwd = buf;
        }
    }

    let result = unsafe { spawn_inner(token.as_ref(), env, &cwd, cols, rows) };
    if !env.is_null() {
        unsafe { DestroyEnvironmentBlock(env) };
    }
    match result {
        Ok((pty, reader, writer)) => {
            if let Some(token) = token {
                *pty.profile.lock().unwrap() = Some((token, hprofile as usize));
            }
            Ok(Spawned {
                pty: Box::new(pty),
                reader: Box::new(reader),
                writer: Box::new(writer),
            })
        }
        Err(err) => {
            if let Some(token) = &token {
                if !hprofile.is_null() {
                    unsafe { UnloadUserProfile(token.0, hprofile) };
                }
            }
            Err(err)
        }
    }
}

unsafe fn spawn_inner(
    token: Option<&Handle>,
    env: *mut c_void,
    cwd: &[u16],
    cols: u16,
    rows: u16,
) -> io::Result<(WinPty, File, File)> {
    unsafe {
        // Pipes: we write to in_write, ConPTY reads in_read; ConPTY writes out_write, we read out_read.
        let (mut in_read, mut in_write, mut out_read, mut out_write): (
            HANDLE,
            HANDLE,
            HANDLE,
            HANDLE,
        ) = (null_mut(), null_mut(), null_mut(), null_mut());
        if CreatePipe(&mut in_read, &mut in_write, null(), 0) == 0 {
            return Err(last_error("CreatePipe"));
        }
        let (in_read, in_write) = (Handle(in_read), Handle(in_write));
        if CreatePipe(&mut out_read, &mut out_write, null(), 0) == 0 {
            return Err(last_error("CreatePipe"));
        }
        let (out_read, out_write) = (Handle(out_read), Handle(out_write));

        let mut hpcon: HPCON = 0;
        let hr = CreatePseudoConsole(coord(cols, rows), in_read.0, out_write.0, 0, &mut hpcon);
        if hr < 0 {
            return Err(io::Error::other(format!("CreatePseudoConsole: 0x{hr:08x}")));
        }
        // From here on, close the pseudo console on any error.
        let close_pc = |e: io::Error| {
            ClosePseudoConsole(hpcon);
            e
        };

        let mut size = 0usize;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
        let mut attr_buf = vec![0u8; size];
        let attrs = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(attrs, 1, 0, &mut size) == 0 {
            return Err(close_pc(last_error("InitializeProcThreadAttributeList")));
        }
        // The attribute value is the HPCON itself, not a pointer to it.
        if UpdateProcThreadAttribute(
            attrs,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpcon as *const c_void,
            size_of::<HPCON>(),
            null_mut(),
            null(),
        ) == 0
        {
            DeleteProcThreadAttributeList(attrs);
            return Err(close_pc(last_error("UpdateProcThreadAttribute")));
        }

        let mut si: STARTUPINFOEXW = zeroed();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        // Null std handles force the child onto the pseudo console even when
        // the agent's own std handles are redirected (service).
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.lpAttributeList = attrs;

        let mut cmd = shell_command();
        let flags = EXTENDED_STARTUPINFO_PRESENT
            | if env.is_null() {
                0
            } else {
                CREATE_UNICODE_ENVIRONMENT
            };
        let cwd_ptr = if cwd.is_empty() { null() } else { cwd.as_ptr() };
        let mut pi: PROCESS_INFORMATION = zeroed();

        let mut ok = match token {
            Some(t) => CreateProcessAsUserW(
                t.0,
                null(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                env,
                cwd_ptr,
                &si.StartupInfo,
                &mut pi,
            ),
            None => 0,
        };
        if ok == 0 {
            let err = GetLastError();
            let may_run_as_self = match token {
                None => true,
                Some(t) => err == ERROR_PRIVILEGE_NOT_HELD && same_user_as_self(t.0),
            };
            if may_run_as_self {
                ok = CreateProcessW(
                    null(),
                    cmd.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    flags,
                    env,
                    cwd_ptr,
                    &si.StartupInfo,
                    &mut pi,
                );
            } else if err == ERROR_PRIVILEGE_NOT_HELD {
                DeleteProcThreadAttributeList(attrs);
                return Err(close_pc(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the agent must run as a service (LocalSystem) to open shells for other users",
                )));
            }
        }
        DeleteProcThreadAttributeList(attrs);
        if ok == 0 {
            return Err(close_pc(last_error("CreateProcess")));
        }
        CloseHandle(pi.hThread);
        // The child owns these ends now.
        drop(in_read);
        drop(out_write);

        let reader = File::from_raw_handle(into_raw(out_read));
        let writer = File::from_raw_handle(into_raw(in_write));
        Ok((
            WinPty {
                hpcon: Mutex::new(Some(hpcon)),
                process: Handle(pi.hProcess),
                profile: Mutex::new(None),
            },
            reader,
            writer,
        ))
    }
}
