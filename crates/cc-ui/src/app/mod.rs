mod activity;
mod api;
mod auth;
mod dashboard;
mod files;
mod icons;
mod machine;
mod machines;
mod metrics;
mod tags;
mod term;
mod term_view;
mod ui;
mod util;
mod ws;

use leptos::prelude::*;
use leptos_router::{
    components::{A, Route, Router, Routes},
    hooks::use_location,
    path,
};
use web_sys::{KeyboardEvent, MouseEvent};

use icons::Icon;
use ui::{Anchor, Menu};

pub fn start() {
    console_error_panic_hook::set_once();
    ui::init_theme();
    leptos::mount::mount_to_body(App);
}

#[component]
fn App() -> impl IntoView {
    let session = auth::session();
    view! {
        <Router>
            {move || match session.get() {
                None => view! { <Login/> }.into_any(),
                Some(s) => view! { <Shell user=s.user/> }.into_any(),
            }}
            <ui::Toaster/>
        </Router>
    }
}

fn narrow() -> bool {
    web_sys::window()
        .and_then(|w| w.inner_width().ok())
        .and_then(|v| v.as_f64())
        .is_some_and(|w| w <= 860.0)
}

#[component]
fn Shell(user: String) -> impl IntoView {
    ui::provide_fleet();
    let collapsed = RwSignal::new(
        web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("cc.sidebar").ok().flatten())
            .is_some_and(|v| v == "collapsed"),
    );
    let mobile_open = RwSignal::new(false);
    let palette = RwSignal::new(false);
    let toggle_ref = NodeRef::<leptos::html::Button>::new();
    let close_drawer = move || {
        if mobile_open.get_untracked() {
            mobile_open.set(false);
            if let Some(b) = toggle_ref.get_untracked() {
                let _ = b.focus();
            }
        }
    };
    let sidebar_expanded = move || {
        let open = if narrow() {
            mobile_open.get()
        } else {
            !collapsed.get()
        };
        if open { "true" } else { "false" }
    };
    let toggle_sidebar = move |_| {
        if narrow() {
            mobile_open.update(|o| *o = !*o);
        } else {
            collapsed.update(|c| *c = !*c);
            if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
                let _ = s.set_item(
                    "cc.sidebar",
                    if collapsed.get_untracked() {
                        "collapsed"
                    } else {
                        "open"
                    },
                );
            }
        }
    };
    // Close the mobile drawer on navigation.
    let location = use_location();
    Effect::new(move |_| {
        location.pathname.track();
        mobile_open.set(false);
    });
    let h = window_event_listener(leptos::ev::keydown, move |ev: KeyboardEvent| {
        if (ev.ctrl_key() || ev.meta_key()) && ev.key().eq_ignore_ascii_case("k") {
            ev.prevent_default();
            palette.update(|p| *p = !*p);
        }
        if ev.key() == "Escape" {
            close_drawer();
        }
    });
    on_cleanup(move || h.remove());

    view! {
        <div class="layout" class:collapsed=collapsed class:mobile-open=mobile_open>
            <Sidebar user=user/>
            <Show when=move || mobile_open.get()>
                <div class="backdrop mobile-only" style="z-index:50" on:click=move |_| close_drawer()></div>
            </Show>
            <div class="inset">
                <header class="topbar">
                    <button class="btn ghost sm icon-only" node_ref=toggle_ref aria-label="Navigation"
                        aria-controls="sidebar" aria-expanded=sidebar_expanded on:click=toggle_sidebar>
                        <Icon name="panel-left"/>
                    </button>
                    <span class="sep"></span>
                    <Crumbs/>
                    <span class="spacer"></span>
                    <button class="btn outline sm search-trigger" on:click=move |_| palette.set(true)>
                        <Icon name="search"/>
                        <span class="label-text">"Search machines, pages…"</span>
                        <span class="kbd">"Ctrl K"</span>
                    </button>
                    <ThemeButton/>
                </header>
                <main>
                    <Routes fallback=|| view! {
                        <div class="page">
                            <ui::EmptyState icon="triangle-alert" title="Page not found".into()>
                                <A href="/" attr:class="btn sm">"Back to the dashboard"</A>
                            </ui::EmptyState>
                        </div>
                    }>
                        <Route path=path!("/") view=dashboard::Dashboard/>
                        <Route path=path!("/machines") view=machines::Machines/>
                        <Route path=path!("/machines/:id") view=machine::MachinePage/>
                        <Route path=path!("/machines/:id/shell") view=term::ShellPage/>
                        <Route path=path!("/machines/:id/files") view=files::FilesPage/>
                        <Route path=path!("/tags") view=tags::TagsPage/>
                        <Route path=path!("/activity") view=activity::ActivityPage/>
                    </Routes>
                </main>
            </div>
            <Palette open=palette/>
        </div>
    }
}

fn sign_out() {
    leptos::task::spawn_local(async move {
        // Also revokes the desktop sessions opened with this login.
        let _ = api::send_json("POST", "/api/logout", &serde_json::json!({})).await;
        auth::set(None);
    });
}

#[component]
fn Sidebar(user: String) -> impl IntoView {
    let fleet = ui::fleet();
    let count = move || fleet.machines.with(|m| m.as_ref().map(|m| m.len()));
    let online = move || {
        fleet
            .machines
            .with(|m| m.as_ref().map(|m| m.iter().filter(|x| x.online).count()))
    };
    let menu = RwSignal::new(None::<Anchor>);
    let initial = user.chars().next().unwrap_or('?').to_string();
    view! {
        <aside class="sidebar" id="sidebar">
            <A href="/" attr:class="brand" attr:aria-label="Control Center, dashboard">
                <span class="logo"><Icon name="terminal"/></span>
                <span class="hide-collapsed">
                    <div>"Control Center"</div>
                    <div class="sub">"Remote administration"</div>
                </span>
            </A>
            <nav aria-label="Main">
                <div class="nav-group">
                    <div class="nav-label hide-collapsed">"Fleet"</div>
                    <A href="/" exact=true attr:class="nav-item" attr:title="Dashboard" attr:aria-label="Dashboard">
                        <Icon name="layout-dashboard"/><span class="hide-collapsed">"Dashboard"</span>
                    </A>
                    <A href="/machines" attr:class="nav-item" attr:title="Machines" attr:aria-label="Machines">
                        <Icon name="server"/><span class="hide-collapsed">"Machines"</span>
                        <span class="count hide-collapsed" title="online / enrolled">{move || match (online(), count()) {
                            (Some(o), Some(c)) => format!("{o}/{c}"),
                            _ => String::new(),
                        }}</span>
                    </A>
                    <A href="/tags" attr:class="nav-item" attr:title="Tags" attr:aria-label="Tags">
                        <Icon name="tags"/><span class="hide-collapsed">"Tags"</span>
                        <span class="count hide-collapsed">{move || fleet.tags.with(|t| if t.is_empty() { String::new() } else { t.len().to_string() })}</span>
                    </A>
                </div>
                <div class="nav-group">
                    <div class="nav-label hide-collapsed">"Audit"</div>
                    <A href="/activity" attr:class="nav-item" attr:title="Activity" attr:aria-label="Activity">
                        <Icon name="activity"/><span class="hide-collapsed">"Activity"</span>
                    </A>
                </div>
            </nav>
            <div class="footer">
                <button class="btn ghost user-button" aria-label=format!("Account: {user}") aria-haspopup="true"
                    aria-expanded=ui::expanded(menu) on:click=move |ev: MouseEvent| ui::toggle_menu(menu, &ev)>
                    <span class="avatar">{initial}</span>
                    <span class="hide-collapsed ellipsis" style="text-align:left">
                        <div class="cell-main">{user.clone()}</div>
                        <div class="cell-sub">"Operator"</div>
                    </span>
                    <span class="spacer hide-collapsed"></span>
                    <Icon name="chevrons-up-down" class="sm hide-collapsed"/>
                </button>
                <Menu state=menu up=true start=true>
                    <div class="menu-label">{user.clone()}</div>
                    <div class="menu-sep"></div>
                    <button class="menu-item" on:click=move |_| ui::set_theme("light")><Icon name="sun"/>"Light"</button>
                    <button class="menu-item" on:click=move |_| ui::set_theme("dark")><Icon name="moon"/>"Dark"</button>
                    <button class="menu-item" on:click=move |_| ui::set_theme("system")><Icon name="laptop"/>"System"</button>
                    <div class="menu-sep"></div>
                    <button class="menu-item" on:click=move |_| sign_out()><Icon name="log-out"/>"Sign out"</button>
                </Menu>
            </div>
        </aside>
    }
}

#[component]
fn ThemeButton() -> impl IntoView {
    let theme = ui::theme();
    let toggle = move |_| ui::set_theme(if ui::is_dark() { "light" } else { "dark" });
    view! {
        <button class="btn ghost sm icon-only" aria-label="Toggle theme" title="Toggle theme" on:click=toggle>
            {move || { theme.track(); if ui::is_dark() { view! { <Icon name="sun"/> } } else { view! { <Icon name="moon"/> } } }}
        </button>
    }
}

#[component]
fn Crumbs() -> impl IntoView {
    let location = use_location();
    let fleet = ui::fleet();
    let parts = move || {
        let path = location.pathname.get();
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let mut out: Vec<(String, String)> = vec![];
        match segs.as_slice() {
            [] => out.push(("Dashboard".into(), "/".into())),
            ["machines", rest @ ..] => {
                out.push(("Machines".into(), "/machines".into()));
                if let Some(id) = rest.first() {
                    let host = fleet.hostname(id).unwrap_or_else(|| "Machine".into());
                    out.push((host, format!("/machines/{id}")));
                    match rest.get(1) {
                        Some(&"shell") => out.push(("Shell".into(), String::new())),
                        Some(&"files") => out.push(("Files".into(), String::new())),
                        _ => {}
                    }
                }
            }
            ["tags", ..] => out.push(("Tags".into(), "/tags".into())),
            ["activity", ..] => out.push(("Activity".into(), "/activity".into())),
            _ => out.push(("Not found".into(), String::new())),
        }
        out
    };
    view! {
        <nav class="crumbs" aria-label="Breadcrumb">
            {move || {
                let p = parts();
                let last = p.len() - 1;
                p.into_iter().enumerate().map(|(i, (label, href))| {
                    let sep = (i > 0).then(|| view! { <Icon name="chevron-right" class="sm"/> });
                    if i == last {
                        view! { {sep}<span class="current ellipsis">{label}</span> }.into_any()
                    } else {
                        view! { {sep}<A href=href attr:class="hide-sm">{label}</A> }.into_any()
                    }
                }).collect_view()
            }}
        </nav>
    }
}

#[derive(Clone)]
enum Cmd {
    Go(String),
    Theme(&'static str),
    SignOut,
}

#[derive(Clone)]
struct Item {
    group: &'static str,
    icon: &'static str,
    label: String,
    sub: String,
    cmd: Cmd,
}

#[component]
fn Palette(open: RwSignal<bool>) -> impl IntoView {
    let fleet = ui::fleet();
    let nav = ui::use_nav();
    let query = RwSignal::new(String::new());
    let active = RwSignal::new(0usize);
    let input_ref = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if open.get() {
            query.set(String::new());
            active.set(0);
            request_animation_frame(move || {
                if let Some(i) = input_ref.get_untracked() {
                    let _ = i.focus();
                }
            });
        }
    });
    let items = move || {
        let q = query.get().to_lowercase();
        let mut all = vec![];
        for (icon, label, path) in [
            ("layout-dashboard", "Dashboard", "/"),
            ("server", "Machines", "/machines"),
            ("tags", "Tags", "/tags"),
            ("activity", "Activity", "/activity"),
        ] {
            all.push(Item {
                group: "Pages",
                icon,
                label: label.into(),
                sub: String::new(),
                cmd: Cmd::Go(path.into()),
            });
        }
        fleet.machines.with(|m| {
            for m in m.iter().flatten() {
                let id = m.id;
                let sub = format!(
                    "{} · {}",
                    util::os_name(m.info.os),
                    if m.online { "online" } else { "offline" }
                );
                all.push(Item {
                    group: "Machines",
                    icon: ui::os_icon(m.info.os),
                    label: m.info.hostname.clone(),
                    sub: sub.clone(),
                    cmd: Cmd::Go(format!("/machines/{id}")),
                });
                if m.online {
                    all.push(Item {
                        group: "Actions",
                        icon: "terminal",
                        label: format!("Shell on {}", m.info.hostname),
                        sub: String::new(),
                        cmd: Cmd::Go(format!("/machines/{id}/shell")),
                    });
                    all.push(Item {
                        group: "Actions",
                        icon: "folder",
                        label: format!("Files on {}", m.info.hostname),
                        sub: String::new(),
                        cmd: Cmd::Go(format!("/machines/{id}/files")),
                    });
                }
            }
        });
        for (icon, label, t) in [
            ("sun", "Light theme", "light"),
            ("moon", "Dark theme", "dark"),
            ("laptop", "System theme", "system"),
        ] {
            all.push(Item {
                group: "Preferences",
                icon,
                label: label.into(),
                sub: String::new(),
                cmd: Cmd::Theme(t),
            });
        }
        all.push(Item {
            group: "Preferences",
            icon: "log-out",
            label: "Sign out".into(),
            sub: String::new(),
            cmd: Cmd::SignOut,
        });
        let words: Vec<&str> = q.split_whitespace().collect();
        let mut hits: Vec<Item> = all
            .into_iter()
            .filter(|i| {
                let hay = format!("{} {}", i.label, i.sub).to_lowercase();
                words.iter().all(|w| hay.contains(w))
            })
            .collect();
        if q.is_empty() {
            hits.retain(|i| i.group != "Actions");
        }
        hits.truncate(40);
        hits
    };
    let run = move |cmd: Cmd| {
        open.set(false);
        match cmd {
            Cmd::Go(p) => nav.go(&p),
            Cmd::Theme(t) => ui::set_theme(t),
            Cmd::SignOut => sign_out(),
        }
    };
    let on_key = move |ev: KeyboardEvent| {
        let n = items().len();
        match ev.key().as_str() {
            "ArrowDown" => {
                ev.prevent_default();
                active.update(|a| *a = if n == 0 { 0 } else { (*a + 1) % n });
            }
            "ArrowUp" => {
                ev.prevent_default();
                active.update(|a| *a = if n == 0 { 0 } else { (*a + n - 1) % n });
            }
            "Enter" => {
                ev.prevent_default();
                if let Some(i) = items().get(active.get_untracked()).cloned() {
                    run(i.cmd);
                }
            }
            _ => {}
        }
    };
    view! {
        <ui::Dialog open=open on_close=Callback::new(move |_| open.set(false)) class="palette" top=true label="Command palette">
            <div class="search">
                <Icon name="search" class="muted"/>
                <label class="sr-only" for="palette-input">"Search pages, machines and actions"</label>
                <input id="palette-input" node_ref=input_ref placeholder="Machine name, page or action"
                    prop:value=move || query.get()
                    on:input=move |ev| { query.set(event_target_value(&ev)); active.set(0); }
                    on:keydown=on_key/>
                <span class="kbd">"Esc"</span>
            </div>
            <div class="results">
                {move || {
                    let list = items();
                    if list.is_empty() {
                        return view! { <div class="empty">"Nothing matches. Try a machine name, or a page such as \u{201c}activity\u{201d}."</div> }.into_any();
                    }
                    let mut last_group = "";
                    list.into_iter().enumerate().map(|(i, item)| {
                        let header = (item.group != last_group).then(|| view! { <div class="group">{item.group}</div> });
                        last_group = item.group;
                        let cmd = item.cmd.clone();
                        view! {
                            {header}
                            <button class="menu-item" class:active=move || active.get() == i
                                on:mousemove=move |_| active.set(i) on:click=move |_| run(cmd.clone())>
                                <Icon name=item.icon/>
                                <span class="ellipsis">{item.label}</span>
                                <span class="spacer"></span>
                                <span class="small muted">{item.sub}</span>
                            </button>
                        }
                    }).collect_view().into_any()
                }}
            </div>
        </ui::Dialog>
    }
}

#[component]
fn Login() -> impl IntoView {
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = auth::notice();
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        busy.set(true);
        error.set(None);
        let req = cc_proto::LoginRequest {
            username: username.get_untracked(),
            password: password.get_untracked(),
        };
        leptos::task::spawn_local(async move {
            match api::post::<_, cc_proto::LoginResponse>("/api/login", &req).await {
                Ok(r) => auth::set(Some(auth::Session {
                    user: req.username,
                    token: r.token,
                    expires_at: r.expires_at,
                })),
                Err(e) => error.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    view! {
        <main class="login">
            <form class="card" on:submit=submit>
                <div class="card-header" style="display:grid;gap:12px">
                    <div class="brand"><span class="logo"><Icon name="terminal"/></span>"Control Center"</div>
                    <div>
                        <h1 style="font-size:20px">"Sign in"</h1>
                        <p class="desc">"Use your operator account. Machine accounts are asked for later, per session."</p>
                    </div>
                </div>
                <div class="card-content grid" style="gap:16px">
                    <div class="field">
                        <label class="label" for="login-user">"Username"</label>
                        <input id="login-user" class="input" autocomplete="username" required bind:value=username autofocus/>
                    </div>
                    <div class="field">
                        <label class="label" for="login-pass">"Password"</label>
                        <input id="login-pass" class="input" type="password" autocomplete="current-password" required bind:value=password/>
                    </div>
                    {move || error.get().map(|e| view! {
                        <div class="alert danger error" role="alert"><Icon name="triangle-alert"/><span>{e}</span></div>
                    })}
                    <button class="btn" disabled=busy>{move || if busy.get() { "Signing in…" } else { "Sign in" }}</button>
                </div>
            </form>
        </main>
    }
}
