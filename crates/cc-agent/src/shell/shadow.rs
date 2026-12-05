//! Password check for the static musl build (Alpine and other musl systems),
//! which cannot load libpam: compare against /etc/shadow with musl's crypt().
//!
//! musl's crypt() handles sha512-crypt, sha256-crypt, md5-crypt and bcrypt
//! (Alpine's default is sha512-crypt). Other hash formats (yescrypt) and
//! network accounts (LDAP/SSSD) are refused. The agent must run as root.

use std::{
    ffi::{CStr, CString, c_char},
    io,
};

unsafe extern "C" {
    fn crypt(key: *const c_char, salt: *const c_char) -> *mut c_char;
}

/// The password hash of `user` from /etc/shadow.
fn shadow_hash(user: &str) -> io::Result<String> {
    let text = std::fs::read_to_string("/etc/shadow").map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot read /etc/shadow (the agent must run as root): {e}"),
        )
    })?;
    text.lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(user)).then(|| f.next().unwrap_or("").to_string())
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong username or password",
            )
        })
}

pub fn check(user: &str, password: &str) -> io::Result<()> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong username or password",
        )
    };
    let hash = shadow_hash(user)?;
    // Locked ("!", "*") or empty: no password login.
    if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
        return Err(denied());
    }
    if !hash.starts_with('$')
        || !["$1$", "$5$", "$6$", "$2a$", "$2b$", "$2y$"]
            .iter()
            .any(|p| hash.starts_with(p))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported password hash format on this machine",
        ));
    }
    let key = CString::new(password).map_err(|_| denied())?;
    let salt = CString::new(hash.as_str()).map_err(|_| denied())?;
    // crypt() uses a static buffer: serialize calls.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let out = unsafe { crypt(key.as_ptr(), salt.as_ptr()) };
    if out.is_null() {
        return Err(denied());
    }
    let computed = unsafe { CStr::from_ptr(out) }.to_bytes();
    let expected = hash.as_bytes();
    let equal = computed.len() == expected.len()
        && computed
            .iter()
            .zip(expected)
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0;
    if equal { Ok(()) } else { Err(denied()) }
}
