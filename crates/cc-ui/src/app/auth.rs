//! The operator's login: a bearer token kept in sessionStorage (one tab, gone
//! when the tab closes) and a reactive signal the whole UI follows.

use leptos::prelude::*;

const KEY: &str = "cc.session";

#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    pub user: String,
    pub token: String,
    pub expires_at: i64,
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.session_storage().ok()?
}

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn load() -> Option<Session> {
    let raw = storage()?.get_item(KEY).ok()??;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let s = Session {
        user: v["user"].as_str()?.to_string(),
        token: v["token"].as_str()?.to_string(),
        expires_at: v["expires_at"].as_i64()?,
    };
    (s.expires_at > now()).then_some(s)
}

thread_local! {
    static SESSION: RwSignal<Option<Session>> = RwSignal::new(load());
    static NOTICE: RwSignal<Option<String>> = RwSignal::new(None);
}

pub fn session() -> RwSignal<Option<Session>> {
    SESSION.with(|s| *s)
}

/// Message for the login page ("your login expired").
pub fn notice() -> RwSignal<Option<String>> {
    NOTICE.with(|s| *s)
}

pub fn token() -> Option<String> {
    session()
        .get_untracked()
        .filter(|s| s.expires_at > now())
        .map(|s| s.token)
}

pub fn set(s: Option<Session>) {
    if let Some(st) = storage() {
        match &s {
            Some(s) => {
                let v = serde_json::json!({"user": s.user, "token": s.token, "expires_at": s.expires_at});
                let _ = st.set_item(KEY, &v.to_string());
            }
            None => {
                let _ = st.remove_item(KEY);
            }
        }
    }
    session().set(s);
}

/// The server refused the token: back to the login page.
pub fn expired() {
    notice().set(Some("Your login expired. Please sign in again.".into()));
    set(None);
}
