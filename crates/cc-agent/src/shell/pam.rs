//! Password check through the host's PAM stack, loaded at runtime with dlopen.
//!
//! The agent binary does not link libpam: it starts on hosts without PAM, and
//! only shell logins fail there ("PAM is not available"). Used for glibc Linux
//! builds and macOS.

use std::{
    ffi::{CString, c_char, c_int, c_void},
    io,
    sync::OnceLock,
};

// Linux-PAM and OpenPAM agree on these values and layouts.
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

type StartFn =
    unsafe extern "C" fn(*const c_char, *const c_char, *const PamConv, *mut *mut c_void) -> c_int;
type FlagsFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;

struct Lib {
    start: StartFn,
    authenticate: FlagsFn,
    acct_mgmt: FlagsFn,
    end: FlagsFn,
}

const CANDIDATES: &[&CStr] = if cfg!(target_os = "macos") {
    &[c"/usr/lib/libpam.2.dylib", c"libpam.dylib"]
} else {
    &[c"libpam.so.0", c"libpam.so"]
};

use std::ffi::CStr;

fn load() -> Option<Lib> {
    unsafe {
        let handle = CANDIDATES
            .iter()
            .map(|n| libc::dlopen(n.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL))
            .find(|h| !h.is_null())?;
        let sym = |name: &CStr| {
            let p = libc::dlsym(handle, name.as_ptr());
            (!p.is_null()).then_some(p)
        };
        // Never dlclose: PAM modules may keep threads or atexit handlers.
        Some(Lib {
            start: std::mem::transmute::<*mut c_void, StartFn>(sym(c"pam_start")?),
            authenticate: std::mem::transmute::<*mut c_void, FlagsFn>(sym(c"pam_authenticate")?),
            acct_mgmt: std::mem::transmute::<*mut c_void, FlagsFn>(sym(c"pam_acct_mgmt")?),
            end: std::mem::transmute::<*mut c_void, FlagsFn>(sym(c"pam_end")?),
        })
    }
}

fn lib() -> Option<&'static Lib> {
    static LIB: OnceLock<Option<Lib>> = OnceLock::new();
    LIB.get_or_init(load).as_ref()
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
            (*out.add(i)).resp = match msg.msg_style {
                PAM_PROMPT_ECHO_OFF => libc::strdup(data.password.as_ptr()),
                PAM_PROMPT_ECHO_ON => libc::strdup(data.user.as_ptr()),
                _ => std::ptr::null_mut(), // info / error text: no answer
            };
        }
        *resp = out;
        PAM_SUCCESS
    }
}

pub fn check(user: &str, password: &str) -> io::Result<()> {
    let lib = lib().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "PAM is not available on this machine",
        )
    })?;
    let data = ConvData {
        user: CString::new(user).map_err(io::Error::other)?,
        password: CString::new(password).map_err(io::Error::other)?,
    };
    let conv = PamConv {
        conv: conversation,
        appdata_ptr: &data as *const ConvData as *mut c_void,
    };
    let mut handle = std::ptr::null_mut();
    unsafe {
        let rc = (lib.start)(c"login".as_ptr(), data.user.as_ptr(), &conv, &mut handle);
        if rc != PAM_SUCCESS {
            return Err(io::Error::other(format!("pam_start failed ({rc})")));
        }
        let mut rc = (lib.authenticate)(handle, 0);
        if rc == PAM_SUCCESS {
            rc = (lib.acct_mgmt)(handle, 0);
        }
        (lib.end)(handle, rc);
        if rc != PAM_SUCCESS {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong username or password",
            ));
        }
    }
    Ok(())
}
