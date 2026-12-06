//! Shell page: OS login, then a terminal running as that account.

use std::{cell::RefCell, rc::Rc};

use cc_proto::{Credentials, TermClientMessage, TermServerMessage, b64};
use leptos::{html, prelude::*};
use leptos_router::components::A;
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{ClipboardEvent, InputEvent, KeyboardEvent, MouseEvent, WheelEvent};

use super::{
    auth,
    icons::Icon,
    machine::{use_id, use_machine},
    term_view::{TermView, key_bytes},
    util::OsLogin,
    ws::{Sender, Socket},
};

#[derive(Clone, PartialEq)]
enum Phase {
    Login,
    Connecting,
    Open,
    Ended(String),
}

type View = Rc<RefCell<TermView>>;

fn schedule_render(view: &View, title: RwSignal<Option<String>>) {
    if std::mem::replace(&mut view.borrow_mut().frame_pending, true) {
        return;
    }
    let view = view.clone();
    request_animation_frame(move || {
        let mut v = view.borrow_mut();
        v.frame_pending = false;
        v.render();
        let t = v.title();
        drop(v);
        if title.try_get_untracked().is_some_and(|old| old != t) {
            title.set(t);
        }
    });
}

fn copy_to_clipboard(text: &str) {
    if let Some(w) = web_sys::window() {
        let _ = w.navigator().clipboard().write_text(text);
    }
}

#[component]
pub fn ShellPage() -> impl IntoView {
    let id = use_id();
    let (machine, _) = use_machine(id);
    let phase = RwSignal::new(Phase::Login);
    let error = RwSignal::new(None::<String>);
    let title = RwSignal::new(None::<String>);
    let ctrl_latch = RwSignal::new(false);
    let view = StoredValue::new_local(None::<View>);
    let sender = StoredValue::new_local(None::<Sender>);
    let observer = StoredValue::new_local(None::<(web_sys::ResizeObserver, Closure<dyn FnMut()>)>);
    let canvas_ref = NodeRef::<html::Canvas>::new();
    let box_ref = NodeRef::<html::Div>::new();
    let input_ref = NodeRef::<html::Textarea>::new();

    let focus = move || {
        if let Some(Some(i)) = input_ref.try_get_untracked() {
            let _ = i.focus();
        }
    };
    let send_bytes = move |bytes: &[u8]| {
        if bytes.is_empty() {
            return;
        }
        if let Some(v) = view.get_value() {
            v.borrow_mut().reset_scroll();
            schedule_render(&v, title);
        }
        sender.with_value(|s| {
            if let Some(s) = s {
                s.send(&TermClientMessage::Input {
                    data: b64::encode(bytes),
                });
            }
        });
    };
    let refit = move || {
        let (Some(v), Some(b)) = (view.get_value(), box_ref.get_untracked()) else {
            return;
        };
        let rect = b.get_bounding_client_rect();
        let changed = v
            .borrow_mut()
            .fit(rect.width() - 16.0, rect.height() - 16.0);
        if let Some((cols, rows)) = changed
            && phase.get_untracked() == Phase::Open
        {
            sender.with_value(|s| {
                if let Some(s) = s {
                    s.send(&TermClientMessage::Resize { cols, rows });
                }
            });
        }
        schedule_render(&v, title);
    };

    // Create the terminal once the canvas exists, and follow the box size.
    Effect::new(move |_| {
        let (Some(canvas), Some(b)) = (canvas_ref.get(), box_ref.get()) else {
            return;
        };
        if view.with_value(|v| v.is_some()) {
            return;
        }
        view.set_value(Some(Rc::new(RefCell::new(TermView::new(canvas)))));
        let cb = Closure::<dyn FnMut()>::new(refit);
        if let Ok(ro) = web_sys::ResizeObserver::new(cb.as_ref().unchecked_ref()) {
            ro.observe(&b);
            observer.set_value(Some((ro, cb)));
        }
        refit();
    });
    on_cleanup(move || {
        observer.try_with_value(|o| {
            if let Some((ro, _)) = o {
                ro.disconnect();
            }
        });
        if let Some(Some(s)) = sender.try_get_value() {
            s.close();
        }
    });

    let connect = Callback::new(move |credentials: Credentials| {
        let Some(v) = view.get_value() else { return };
        phase.set(Phase::Connecting);
        error.set(None);
        let id = id.get_untracked();
        leptos::task::spawn_local(async move {
            let mut sock = match Socket::open(&format!("/api/machines/{id}/shell")).await {
                Ok(s) => s,
                Err(e) => {
                    error.set(Some(e));
                    phase.set(Phase::Login);
                    return;
                }
            };
            let (cols, rows) = {
                let mut t = v.borrow_mut();
                t.reset();
                (t.cols, t.rows)
            };
            sock.send(&TermClientMessage::Auth {
                token: auth::token().unwrap_or_default(),
                cols,
                rows,
                credentials,
            });
            match sock.recv_json::<TermServerMessage>().await {
                Ok(TermServerMessage::Opened) => {}
                Ok(TermServerMessage::Exit { error: e, .. }) => {
                    error.set(Some(
                        e.unwrap_or_else(|| "The shell could not start.".into()),
                    ));
                    phase.set(Phase::Login);
                    return;
                }
                Ok(TermServerMessage::Output { .. }) => {}
                Err(e) => {
                    error.set(Some(e));
                    phase.set(Phase::Login);
                    return;
                }
            }
            if sender.try_set_value(Some(sock.sender())).is_some() {
                return; // the page is gone
            }
            phase.set(Phase::Open);
            focus();
            schedule_render(&v, title);
            let end = loop {
                match sock.recv_json::<TermServerMessage>().await {
                    Ok(TermServerMessage::Output { data }) => {
                        if let Some(bytes) = b64::decode(&data) {
                            v.borrow_mut().feed(&bytes);
                            schedule_render(&v, title);
                        }
                    }
                    Ok(TermServerMessage::Exit { code, error }) => {
                        break error.unwrap_or_else(|| match code {
                            Some(c) => format!("The shell exited (code {c})."),
                            None => "The shell exited.".into(),
                        });
                    }
                    Ok(TermServerMessage::Opened) => {}
                    Err(e) => break format!("Disconnected: {e}"),
                }
            };
            let _ = sender.try_set_value(None);
            let _ = phase.try_set(Phase::Ended(end));
        });
    });

    // ----- input -----
    let on_keydown = move |ev: KeyboardEvent| {
        if ev.is_composing() {
            return;
        }
        let Some(v) = view.get_value() else { return };
        let key = ev.key();
        let ctrl = ev.ctrl_key() || ev.meta_key();
        let has_sel = v.borrow().selected_text().is_some();
        if ctrl && key.eq_ignore_ascii_case("c") && (ev.shift_key() || has_sel) {
            if let Some(t) = v.borrow().selected_text() {
                copy_to_clipboard(&t);
            }
            v.borrow_mut().selection = None;
            schedule_render(&v, title);
            ev.prevent_default();
            return;
        }
        if ctrl && key.eq_ignore_ascii_case("v") {
            return; // the paste event follows
        }
        if ev.shift_key() && (key == "PageUp" || key == "PageDown") {
            let rows = v.borrow().rows as i32 - 1;
            v.borrow_mut()
                .scroll(if key == "PageUp" { rows } else { -rows });
            schedule_render(&v, title);
            ev.prevent_default();
            return;
        }
        let app_cursor = v.borrow().parser.screen().application_cursor();
        if let Some(b) = key_bytes(&ev, app_cursor) {
            ev.prevent_default();
            ctrl_latch.set(false);
            send_bytes(&b);
        }
    };
    let take_text = move || {
        let Some(i) = input_ref.get_untracked() else {
            return;
        };
        let text = i.value();
        i.set_value("");
        if text.is_empty() {
            return;
        }
        // Sticky Ctrl from the touch key bar: turn one letter into a control code.
        if ctrl_latch.get_untracked() && text.chars().count() == 1 {
            ctrl_latch.set(false);
            let c = text.chars().next().unwrap_or(' ').to_ascii_lowercase();
            if c.is_ascii_lowercase() {
                return send_bytes(&[c as u8 - b'a' + 1]);
            }
        }
        send_bytes(text.replace('\n', "\r").as_bytes());
    };
    let on_input = move |ev: leptos::ev::Event| {
        if ev.dyn_ref::<InputEvent>().is_some_and(|e| e.is_composing()) {
            return;
        }
        take_text();
    };
    let on_paste = move |ev: ClipboardEvent| {
        ev.prevent_default();
        let Some(text) = ev.clipboard_data().and_then(|d| d.get_data("text").ok()) else {
            return;
        };
        let text = text.replace("\r\n", "\r").replace('\n', "\r");
        let bracketed = view
            .get_value()
            .is_some_and(|v| v.borrow().parser.screen().bracketed_paste());
        if bracketed {
            send_bytes(format!("\x1b[200~{text}\x1b[201~").as_bytes());
        } else {
            send_bytes(text.as_bytes());
        }
    };
    let set_focus = move |on: bool| {
        if let Some(v) = view.get_value() {
            v.borrow_mut().focused = on;
            schedule_render(&v, title);
        }
    };

    // ----- mouse: selection (copies on release) and scrolling -----
    let selecting = StoredValue::new(false);
    let on_mousedown = move |ev: MouseEvent| {
        if ev.button() != 0 {
            return;
        }
        ev.prevent_default(); // keep the focus in the hidden input
        focus();
        if let Some(v) = view.get_value() {
            let p = v
                .borrow()
                .cell_at(ev.offset_x() as f64, ev.offset_y() as f64);
            v.borrow_mut().selection = Some((p, p));
            selecting.set_value(true);
            schedule_render(&v, title);
        }
    };
    let on_mousemove = move |ev: MouseEvent| {
        if !selecting.get_value() || ev.buttons() & 1 == 0 {
            return;
        }
        if let Some(v) = view.get_value() {
            let p = v
                .borrow()
                .cell_at(ev.offset_x() as f64, ev.offset_y() as f64);
            let mut t = v.borrow_mut();
            if let Some((a, _)) = t.selection {
                t.selection = Some((a, p));
            }
            drop(t);
            schedule_render(&v, title);
        }
    };
    let on_mouseup = move |_: MouseEvent| {
        selecting.set_value(false);
        if let Some(t) = view.get_value().and_then(|v| v.borrow().selected_text()) {
            copy_to_clipboard(&t);
        }
    };
    let on_wheel = move |ev: WheelEvent| {
        let Some(v) = view.get_value() else { return };
        ev.prevent_default();
        let lines = if ev.delta_y() < 0.0 { 3 } else { -3 };
        let (alt, app_cursor) = {
            let t = v.borrow();
            (
                t.parser.screen().alternate_screen(),
                t.parser.screen().application_cursor(),
            )
        };
        if alt {
            // Full-screen programs (less, vim, htop) get arrow keys.
            let key = match (lines > 0, app_cursor) {
                (true, true) => "\x1bOA",
                (true, false) => "\x1b[A",
                (false, true) => "\x1bOB",
                (false, false) => "\x1b[B",
            };
            send_bytes(key.repeat(3).as_bytes());
        } else {
            v.borrow_mut().scroll(lines);
            schedule_render(&v, title);
        }
    };
    let font = move |delta: f64| {
        if let Some(v) = view.get_value() {
            let size = v.borrow().font_size() + delta;
            v.borrow_mut().set_font_size(size);
            refit();
        }
    };
    let key_button = move |bytes: &'static [u8]| {
        move |ev: MouseEvent| {
            ev.prevent_default();
            focus();
            send_bytes(bytes);
        }
    };

    let hostname = move || {
        machine.with(|m| {
            m.as_ref()
                .map(|m| m.info.hostname.clone())
                .unwrap_or_default()
        })
    };
    view! {
        <div class="shell-page">
            <div class="shell-bar">
                <A href=move || format!("/machines/{}", id.get()) attr:class="btn ghost sm"><Icon name="arrow-left"/>{hostname}</A>
                <span class="badge" class:success=move || phase.get() == Phase::Open class:secondary=move || phase.get() != Phase::Open>
                    {move || match phase.get() { Phase::Open => "Connected", Phase::Connecting => "Connecting", _ => "Not connected" }}
                </span>
                <span class="muted small ellipsis mono">{move || title.get()}</span>
                <span class="spacer"></span>
                <button class="btn ghost sm" title="Smaller text" aria-label="Smaller text" on:click=move |_| font(-1.0)>"A−"</button>
                <button class="btn ghost sm" title="Larger text" aria-label="Larger text" on:click=move |_| font(1.0)>"A+"</button>
                <Show when=move || phase.get() == Phase::Open>
                    <button class="btn outline sm" on:click=move |_| sender.with_value(|s| if let Some(s) = s { s.close() })><Icon name="x"/>"Disconnect"</button>
                </Show>
            </div>
            <div class="term-box" node_ref=box_ref on:click=move |_| focus()>
                <canvas node_ref=canvas_ref
                    on:mousedown=on_mousedown on:mousemove=on_mousemove on:mouseup=on_mouseup on:wheel=on_wheel></canvas>
                <textarea class="term-input" node_ref=input_ref aria-label="Terminal input"
                    autocapitalize="off" autocomplete="off" spellcheck="false"
                    on:keydown=on_keydown on:input=on_input on:paste=on_paste
                    on:compositionend=move |_| take_text()
                    on:focus=move |_| set_focus(true) on:blur=move |_| set_focus(false)></textarea>
                {move || match phase.get() {
                    Phase::Login | Phase::Connecting => view! {
                        <div class="overlay">
                            <OsLogin machine=id.get_untracked() title="Open a shell" error=error
                                busy=Signal::derive(move || phase.get() == Phase::Connecting) on_submit=connect/>
                        </div>
                    }.into_any(),
                    Phase::Ended(msg) => view! {
                        <div class="overlay bottom">
                            <div class="card">
                                <div class="card-content row">
                                    <span class="ellipsis" style="flex:1">{msg}</span>
                                    <button class="btn sm" on:click=move |_| phase.set(Phase::Login)><Icon name="refresh-cw"/>"Reconnect"</button>
                                </div>
                            </div>
                        </div>
                    }.into_any(),
                    Phase::Open => ().into_any(),
                }}
            </div>
            <div class="keybar">
                <button class="btn outline sm" on:mousedown=key_button(b"\x1b")>"Esc"</button>
                <button class="btn outline sm" on:mousedown=key_button(b"\t")>"Tab"</button>
                <button class="btn outline sm" class:on=ctrl_latch on:mousedown=move |ev: MouseEvent| { ev.prevent_default(); focus(); ctrl_latch.update(|c| *c = !*c); }>"Ctrl"</button>
                <button class="btn outline sm" on:mousedown=key_button(b"\x1b[A")>"↑"</button>
                <button class="btn outline sm" on:mousedown=key_button(b"\x1b[B")>"↓"</button>
                <button class="btn outline sm" on:mousedown=key_button(b"\x1b[D")>"←"</button>
                <button class="btn outline sm" on:mousedown=key_button(b"\x1b[C")>"→"</button>
            </div>
        </div>
    }
}
