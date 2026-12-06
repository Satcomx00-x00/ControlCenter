//! Formatting helpers and small shared components.

use cc_proto::{Credentials, DesktopState, Machine, OsKind};
use leptos::prelude::*;

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else if v < 10.0 {
        format!("{v:.1} {}", UNITS[i])
    } else {
        format!("{v:.0} {}", UNITS[i])
    }
}

pub fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// "3 min ago", "2 h ago", or the date for anything older than a week.
pub fn ago(t: i64) -> String {
    let d = now() - t;
    match d {
        i64::MIN..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86_399 => format!("{} h ago", d / 3600),
        86_400..=604_799 => format!("{} d ago", d / 86_400),
        _ => date(t),
    }
}

pub fn date(t: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(t as f64 * 1000.0));
    String::from(d.to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED))
}

pub fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else {
        format!("{m} min")
    }
}

pub fn os_name(os: OsKind) -> &'static str {
    match os {
        OsKind::Windows => "Windows",
        OsKind::Linux => "Linux",
        OsKind::Macos => "macOS",
        OsKind::Other => "Other",
    }
}

/// The OS version, prefixed with the OS name unless it already contains it
/// ("Microsoft Windows [version 10.0…]", "Linux Ubuntu 24.04 LTS").
pub fn os_label(m: &Machine) -> String {
    let name = os_name(m.info.os);
    let v = &m.info.os_version;
    if v.to_lowercase().contains(&name.to_lowercase()) {
        v.clone()
    } else {
        format!("{name} {v}")
    }
}

pub fn desktop_label(m: &Machine) -> String {
    match m.status.as_ref().map(|s| &s.desktop) {
        Some(DesktopState::Active { kind }) => format!("Active ({kind})"),
        Some(DesktopState::LoginScreen { kind }) => format!("Login screen ({kind})"),
        Some(DesktopState::Headless) => "No display".into(),
        None => "Unknown".into(),
    }
}

pub fn kyber_label(m: &Machine) -> String {
    match m.status.as_ref().and_then(|s| s.kyber.as_ref()) {
        None => "Not installed".into(),
        Some(k) if !k.running => "Installed, not running".into(),
        Some(k) if k.managed.is_some() => "Ready".into(),
        Some(k) => match &k.setup_error {
            Some(e) => format!("Setup failed: {e}"),
            None => "Running, being configured".into(),
        },
    }
}

/// True when Connect would open a desktop.
pub fn desktop_ready(m: &Machine) -> bool {
    m.online
        && m.status
            .as_ref()
            .is_some_and(|s| s.desktop.has_display() && s.kyber.as_ref().is_some_and(|k| k.running))
}

fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

/// The OS account an operator last used on a machine (never the password).
pub fn remembered_user(machine: &str) -> String {
    local_storage()
        .and_then(|s| s.get_item(&format!("cc.osuser.{machine}")).ok()?)
        .unwrap_or_default()
}

fn remember_user(machine: &str, user: &str) {
    if let Some(s) = local_storage() {
        let _ = s.set_item(&format!("cc.osuser.{machine}"), user);
    }
}

/// OS username and password for a shell or file session. The password is
/// sent once to the agent and never kept.
#[component]
pub fn OsLogin(
    machine: String,
    title: &'static str,
    #[prop(into)] error: Signal<Option<String>>,
    #[prop(into)] busy: Signal<bool>,
    on_submit: Callback<Credentials>,
) -> impl IntoView {
    let username = RwSignal::new(remembered_user(&machine));
    let password = RwSignal::new(String::new());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let user = username.get_untracked().trim().to_string();
        remember_user(&machine, &user);
        on_submit.run(Credentials {
            username: user,
            password: password.get_untracked(),
        });
        password.set(String::new());
    };
    let has_user = !username.get_untracked().is_empty();
    view! {
        <form class="card oslogin" on:submit=submit>
            <div class="card-header">
                <div>
                    <h2>{title}</h2>
                    <p class="desc">"Sign in with an account of this machine. Everything runs with that account's rights."</p>
                </div>
            </div>
            <div class="card-content grid" style="gap:14px">
                <div class="field">
                    <label class="label" for="os-user">"OS username"</label>
                    <input id="os-user" class="input" bind:value=username required autocomplete="off" autocapitalize="off" spellcheck="false"
                        placeholder="user, DOMAIN\\user or user@domain" autofocus=!has_user/>
                </div>
                <div class="field">
                    <label class="label" for="os-pass">"Password"</label>
                    <input id="os-pass" class="input" type="password" bind:value=password autocomplete="off" autofocus=has_user/>
                </div>
                {move || error.get().map(|e| view! { <div class="alert danger error"><span>{e}</span></div> })}
                <button class="btn" disabled=busy>{move || if busy.get() { "Connecting…" } else { "Connect" }}</button>
            </div>
        </form>
    }
}
