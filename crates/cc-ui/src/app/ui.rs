//! Shared UI pieces in the shadcn/ui style: toasts, menus, dialogs, theme,
//! navigation and the fleet store every page reads.

use std::{cell::Cell, time::Duration};

use cc_proto::{Machine, OsKind, TagCount};
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use wasm_bindgen::JsCast;
use web_sys::MouseEvent;

use super::{api, icons::Icon};

// ----- toasts -----

#[derive(Clone)]
struct Toast {
    id: u32,
    ok: bool,
    text: String,
}

thread_local! {
    static TOASTS: RwSignal<Vec<Toast>> = RwSignal::new(vec![]);
    static NEXT_TOAST: Cell<u32> = const { Cell::new(0) };
    static THEME: RwSignal<String> = RwSignal::new(String::from("system"));
}

fn push_toast(ok: bool, text: String) {
    let id = NEXT_TOAST.with(|n| {
        let v = n.get();
        n.set(v + 1);
        v
    });
    let list = TOASTS.with(|t| *t);
    list.update(|l| {
        l.push(Toast { id, ok, text });
        if l.len() > 4 {
            l.remove(0);
        }
    });
    set_timeout(
        move || list.update(|l| l.retain(|t| t.id != id)),
        Duration::from_secs(if ok { 4 } else { 8 }),
    );
}

pub fn toast(text: impl Into<String>) {
    push_toast(true, text.into());
}

pub fn toast_err(text: impl Into<String>) {
    push_toast(false, text.into());
}

#[component]
pub fn Toaster() -> impl IntoView {
    let list = TOASTS.with(|t| *t);
    view! {
        <div class="toaster" role="status" aria-live="polite">
            <For each=move || list.get() key=|t| t.id children=move |t| {
                let id = t.id;
                view! {
                    <div class="toast" class:ok=t.ok class:err=!t.ok>
                        <Icon name=if t.ok { "circle-check" } else { "circle-x" }/>
                        <span>{t.text}</span>
                        <button class="btn ghost xs icon-only close" aria-label="Dismiss"
                            on:click=move |_| list.update(|l| l.retain(|x| x.id != id))>
                            <Icon name="x" class="sm"/>
                        </button>
                    </div>
                }
            }/>
        </div>
    }
}

// ----- theme -----

pub fn theme() -> RwSignal<String> {
    THEME.with(|t| *t)
}

fn apply_theme(t: &str) {
    let Some(w) = web_sys::window() else { return };
    let dark = t == "dark"
        || (t == "system"
            && w.match_media("(prefers-color-scheme: dark)")
                .ok()
                .flatten()
                .is_some_and(|m| m.matches()));
    if let Some(root) = w.document().and_then(|d| d.document_element()) {
        let _ = root.class_list().toggle_with_force("dark", dark);
    }
}

pub fn init_theme() {
    let saved = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item("cc.theme").ok().flatten())
        .unwrap_or_else(|| "system".into());
    apply_theme(&saved);
    theme().set(saved);
}

pub fn set_theme(t: &str) {
    if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = s.set_item("cc.theme", t);
    }
    apply_theme(t);
    theme().set(t.to_string());
}

pub fn is_dark() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
        .is_some_and(|r| r.class_list().contains("dark"))
}

// ----- navigation -----

/// `use_navigate`, as a `Copy` handle usable inside menus and reactive views.
#[derive(Clone, Copy)]
pub struct Nav(StoredValue<GoFn, LocalStorage>);

type GoFn = Box<dyn Fn(&str)>;

pub fn use_nav() -> Nav {
    let n = use_navigate();
    Nav(StoredValue::new_local(Box::new(move |p: &str| {
        n(p, Default::default())
    })))
}

impl Nav {
    pub fn go(self, path: &str) {
        self.0.try_with_value(|f| f(path));
    }
}

// ----- menus and dialogs -----

/// Where a menu opens: the trigger's box, in viewport pixels.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Anchor {
    left: f64,
    right: f64,
    top: f64,
    bottom: f64,
}

thread_local! {
    /// The control that opened the current menu or dialog; focus returns to
    /// it when that closes.
    static RETURN_FOCUS: std::cell::RefCell<Option<web_sys::HtmlElement>> = const { std::cell::RefCell::new(None) };
}

fn remember_focus() {
    let active = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
    RETURN_FOCUS.with(|r| *r.borrow_mut() = active);
}

fn restore_focus() {
    if let Some(el) = RETURN_FOCUS.with(|r| r.borrow_mut().take()) {
        let _ = el.focus();
    }
}

/// Focuses the first enabled control inside the element matching `selector`.
fn focus_first(selector: &'static str) {
    request_animation_frame(move || {
        let el = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| {
                d.query_selector(&format!(
                    "{selector} input:not([disabled]), {selector} button:not([disabled]), {selector} a[href]"
                ))
                .ok()
                .flatten()
            })
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
        if let Some(el) = el {
            let _ = el.focus();
        }
    });
}

/// `aria-expanded` for a menu trigger.
pub fn expanded(state: RwSignal<Option<Anchor>>) -> impl Fn() -> &'static str + Copy {
    move || {
        if state.get().is_some() {
            "true"
        } else {
            "false"
        }
    }
}

/// Opens (or closes) the menu under the clicked element.
pub fn toggle_menu(state: RwSignal<Option<Anchor>>, ev: &MouseEvent) {
    ev.stop_propagation();
    if state.get_untracked().is_some() {
        state.set(None);
        return;
    }
    let el = ev
        .current_target()
        .and_then(|t| t.dyn_into::<web_sys::Element>().ok());
    if let Some(el) = el {
        RETURN_FOCUS.with(|r| *r.borrow_mut() = el.clone().dyn_into().ok());
        let r = el.get_bounding_client_rect();
        state.set(Some(Anchor {
            left: r.left(),
            right: r.right(),
            top: r.top(),
            bottom: r.bottom(),
        }));
    }
}

fn viewport() -> (f64, f64) {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
        .map(|e| (e.client_width() as f64, e.client_height() as f64))
        .unwrap_or((1280.0, 800.0))
}

/// A dropdown menu, drawn fixed to the viewport so tables do not clip it.
/// Opening it focuses its first item; any click or Escape closes it, and
/// Escape returns focus to the trigger.
#[component]
pub fn Menu(
    state: RwSignal<Option<Anchor>>,
    /// Align with the trigger's left edge (default: right edge).
    #[prop(optional)]
    start: bool,
    /// Open above the trigger.
    #[prop(optional)]
    up: bool,
    children: ChildrenFn,
) -> impl IntoView {
    let style = move || {
        state
            .get()
            .map(|a| {
                let (w, h) = viewport();
                let x = if start {
                    format!("left:{}px", a.left)
                } else {
                    format!("right:{}px", w - a.right)
                };
                let y = if up {
                    format!("bottom:{}px", h - a.top + 4.0)
                } else {
                    format!("top:{}px", a.bottom + 4.0)
                };
                format!("{x};{y}")
            })
            .unwrap_or_default()
    };
    Effect::new(move |_| {
        if state.get().is_some() {
            focus_first(".menu");
        }
    });
    let h = window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() == "Escape" && state.get_untracked().is_some() {
            state.set(None);
            restore_focus();
        }
    });
    on_cleanup(move || h.remove());
    view! {
        <Show when=move || state.get().is_some()>
            <div class="menu-catcher" on:click=move |_| state.set(None) on:wheel=move |_| state.set(None)></div>
            <div class="menu" style=style on:click=move |_| state.set(None)>{children()}</div>
        </Show>
    }
}

/// A modal dialog; Escape or a click outside calls `on_close`. Opening it
/// moves focus inside, closing it returns focus where it was.
#[component]
pub fn Dialog(
    #[prop(into)] open: Signal<bool>,
    on_close: Callback<()>,
    #[prop(optional)] class: &'static str,
    #[prop(optional)] top: bool,
    /// Accessible name of the dialog.
    label: &'static str,
    children: ChildrenFn,
) -> impl IntoView {
    let h = window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() == "Escape" && open.get_untracked() {
            on_close.run(());
        }
    });
    on_cleanup(move || h.remove());
    Effect::new(move |was_open: Option<bool>| {
        let now = open.get();
        match (was_open.unwrap_or(false), now) {
            (false, true) => {
                remember_focus();
                focus_first(".dialog");
            }
            (true, false) => restore_focus(),
            _ => {}
        }
        now
    });
    view! {
        <Show when=move || open.get()>
            <div class="backdrop" class:top=top on:click=move |_| on_close.run(())>
                <div class=format!("dialog {class}") role="dialog" aria-modal="true" aria-label=label
                    on:click=|ev: MouseEvent| ev.stop_propagation()>
                    {children()}
                </div>
            </div>
        </Show>
    }
}

#[component]
pub fn EmptyState(icon: &'static str, title: String, children: Children) -> impl IntoView {
    view! {
        <div class="empty-state">
            <div class="icon-box"><Icon name=icon class="lg"/></div>
            <h3>{title}</h3>
            <div class="small">{children()}</div>
        </div>
    }
}

/// A loading placeholder that says what is loading.
#[component]
pub fn Loading(what: &'static str, #[prop(default = 160)] height: u32) -> impl IntoView {
    view! {
        <div class="skeleton" style=format!("height:{height}px") role="status" aria-live="polite">
            {format!("Loading {what}…")}
        </div>
    }
}

/// Error state: what failed and what happens next.
#[component]
pub fn ErrorAlert(#[prop(into)] message: String, next: &'static str) -> impl IntoView {
    view! {
        <div class="alert danger error" role="alert">
            <Icon name="triangle-alert"/>
            <div><div>{message}</div><div class="small">{next}</div></div>
        </div>
    }
}

pub fn os_icon(os: OsKind) -> &'static str {
    match os {
        OsKind::Windows => "monitor",
        OsKind::Macos => "laptop",
        OsKind::Linux => "server",
        OsKind::Other => "cpu",
    }
}

// ----- fleet store -----

/// The unfiltered machine list and tag counts, refreshed every 5 s and
/// shared by the sidebar, the dashboard, breadcrumbs and the command palette.
#[derive(Clone, Copy)]
pub struct Fleet {
    pub machines: RwSignal<Option<Vec<Machine>>>,
    pub tags: RwSignal<Vec<TagCount>>,
    /// Why the last refresh failed, if it did.
    pub error: RwSignal<Option<String>>,
    refresh: RwSignal<u32>,
}

impl Fleet {
    pub fn reload(&self) {
        self.refresh.update(|n| *n += 1);
    }

    pub fn hostname(&self, id: &str) -> Option<String> {
        self.machines.with(|m| {
            m.as_ref()?
                .iter()
                .find(|m| m.id.to_string() == id)
                .map(|m| m.info.hostname.clone())
        })
    }
}

pub fn provide_fleet() {
    let fleet = Fleet {
        machines: RwSignal::new(None),
        tags: RwSignal::new(vec![]),
        error: RwSignal::new(None),
        refresh: RwSignal::new(0),
    };
    let load = move || {
        leptos::task::spawn_local(async move {
            let (list, tags) = futures::join!(
                api::get::<Vec<Machine>>("/api/machines"),
                api::get::<Vec<TagCount>>("/api/tags")
            );
            match list {
                Ok(mut l) => {
                    l.sort_by(|a, b| {
                        b.online.cmp(&a.online).then_with(|| {
                            a.info
                                .hostname
                                .to_lowercase()
                                .cmp(&b.info.hostname.to_lowercase())
                        })
                    });
                    let _ = fleet.machines.try_set(Some(l));
                    let _ = fleet.error.try_set(None);
                }
                Err(e) => {
                    let _ = fleet.error.try_set(Some(e.message));
                }
            }
            if let Ok(t) = tags {
                let _ = fleet.tags.try_set(t);
            }
        });
    };
    Effect::new(move |_| {
        fleet.refresh.track();
        load();
    });
    if let Ok(h) = set_interval_with_handle(load, Duration::from_secs(5)) {
        on_cleanup(move || h.clear());
    }
    provide_context(fleet);
}

pub fn fleet() -> Fleet {
    expect_context::<Fleet>()
}
