mod api;
mod auth;
mod files;
mod machine;
mod machines;
mod metrics;
mod term;
mod term_view;
mod util;
mod ws;

use leptos::prelude::*;
use leptos_router::{
    components::{A, Route, Router, Routes},
    path,
};

pub fn start() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(App);
}

#[component]
fn App() -> impl IntoView {
    let session = auth::session();
    view! {
        <Router>
            {move || match session.get() {
                None => view! { <Login/> }.into_any(),
                Some(s) => view! {
                    <TopBar user=s.user/>
                    <main>
                        <Routes fallback=|| view! { <p class="empty">"Page not found."</p> }>
                            <Route path=path!("/") view=machines::Machines/>
                            <Route path=path!("/machines/:id") view=machine::MachinePage/>
                            <Route path=path!("/machines/:id/shell") view=term::ShellPage/>
                            <Route path=path!("/machines/:id/files") view=files::FilesPage/>
                        </Routes>
                    </main>
                }
                .into_any(),
            }}
        </Router>
    }
}

#[component]
fn TopBar(user: String) -> impl IntoView {
    let logout = move |_| {
        leptos::task::spawn_local(async move {
            // Also revokes the desktop sessions opened with this login.
            let _ = api::send_json("POST", "/api/logout", &serde_json::json!({})).await;
            auth::set(None);
        });
    };
    view! {
        <header class="topbar">
            <A href="/" attr:class="brand">
                <Logo size=22/>
                "Control Center"
            </A>
            <span class="spacer"></span>
            <span class="muted">{user}</span>
            <button class="ghost" on:click=logout>"Sign out"</button>
        </header>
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
        <div class="login">
            <form on:submit=submit>
                <h1><Logo size=28/>"Control Center"</h1>
                <label>"Username"
                    <input autocomplete="username" required bind:value=username autofocus/>
                </label>
                <label>"Password"
                    <input type="password" autocomplete="current-password" required bind:value=password/>
                </label>
                {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
                <button class="primary" disabled=busy>{move || if busy.get() { "Signing in…" } else { "Sign in" }}</button>
            </form>
        </div>
    }
}

#[component]
fn Logo(size: u32) -> impl IntoView {
    view! {
        <svg width=size height=size viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" rx="7" fill="#1f6feb"/>
            <path d="M8 11l6 5-6 5M16 22h8" stroke="#fff" stroke-width="2.6" fill="none"
                stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
    }
}
