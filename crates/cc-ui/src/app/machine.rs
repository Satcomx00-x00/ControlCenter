//! One machine: status, actions, tags, live metrics and inventory.

use cc_proto::{
    AgentId, ConnectMode, ConnectRequest, ConnectResponse, InventoryResponse, Machine, OsKind,
    SetTagsRequest, TagCount,
};
use leptos::prelude::*;
use leptos_router::{
    components::A,
    hooks::{use_navigate, use_params_map},
};
use wasm_bindgen::JsValue;

use super::{api, metrics::LiveMetrics, util};

/// Opens a remote desktop (Kyber web client in a new tab), or the shell page
/// when the server decides the machine has no streamable desktop.
pub fn connect(
    id: AgentId,
    mode: ConnectMode,
    busy: RwSignal<bool>,
    error: RwSignal<Option<String>>,
    go: impl Fn(String) + 'static,
) {
    if mode == ConnectMode::Shell {
        go(format!("/machines/{id}/shell"));
        return;
    }
    // Open the tab now, while the click still counts as a user gesture;
    // popup blockers refuse window.open after an await.
    let window = web_sys::window().expect("window");
    let tab = window
        .open_with_url_and_target("about:blank", "_blank")
        .ok()
        .flatten();
    busy.set(true);
    error.set(None);
    leptos::task::spawn_local(async move {
        let r = api::post::<_, ConnectResponse>(
            &format!("/api/machines/{id}/connect"),
            &ConnectRequest { mode },
        )
        .await;
        busy.set(false);
        match r {
            Ok(ConnectResponse::Desktop { url, .. }) => match tab {
                Some(t) => {
                    let _ = t.set_opener(&JsValue::NULL);
                    let _ = t.location().set_href(&url);
                }
                None => {
                    let _ = web_sys::window().expect("window").location().set_href(&url);
                }
            },
            Ok(ConnectResponse::Shell { .. }) => {
                if let Some(t) = tab {
                    let _ = t.close();
                }
                go(format!("/machines/{id}/shell"));
            }
            Err(e) => {
                if let Some(t) = tab {
                    let _ = t.close();
                }
                error.set(Some(e.message));
            }
        }
    });
}

/// Polls one machine every 5 s.
pub fn use_machine(id: Signal<String>) -> (RwSignal<Option<Machine>>, RwSignal<Option<String>>) {
    let machine = RwSignal::new(None::<Machine>);
    let error = RwSignal::new(None::<String>);
    let load = move || {
        let id = id.get_untracked();
        leptos::task::spawn_local(async move {
            match api::get::<Machine>(&format!("/api/machines/{id}")).await {
                Ok(m) => {
                    machine.set(Some(m));
                    error.set(None);
                }
                Err(e) => error.set(Some(e.message)),
            }
        });
    };
    Effect::new(move |_| {
        id.track();
        load();
    });
    if let Ok(h) = set_interval_with_handle(load, std::time::Duration::from_secs(5)) {
        on_cleanup(move || h.clear());
    }
    (machine, error)
}

pub fn use_id() -> Signal<String> {
    let params = use_params_map();
    Signal::derive(move || params.with(|p| p.get("id").unwrap_or_default()))
}

#[component]
pub fn MachinePage() -> impl IntoView {
    let id = use_id();
    let (machine, error) = use_machine(id);
    view! {
        {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
        {move || match machine.get() {
            None => view! { <p class="empty">"Loading…"</p> }.into_any(),
            Some(m) => view! { <Details m=m error=error/> }.into_any(),
        }}
        <Show when=move || machine.with(|m| m.as_ref().is_some_and(|m| m.online))>
            <LiveMetrics id=id.get_untracked()/>
        </Show>
        <InventoryCard id=id.get_untracked()/>
    }
}

#[component]
fn Details(m: Machine, error: RwSignal<Option<String>>) -> impl IntoView {
    let id = m.id;
    let navigate = use_navigate();
    let busy = RwSignal::new(false);
    let ready = util::desktop_ready(&m);
    let status = m.status.clone();
    let kyber = status.as_ref().and_then(|s| s.kyber.clone());
    let can_install = m.online && m.info.os == OsKind::Windows && kyber.is_none();
    let install_msg = RwSignal::new(None::<String>);
    let install = move |_| {
        leptos::task::spawn_local(async move {
            match api::send_json(
                "POST",
                &format!("/api/machines/{id}/kyber/install"),
                &serde_json::json!({}),
            )
            .await
            {
                Ok(()) => install_msg.set(Some("Installation started.".into())),
                Err(e) => install_msg.set(Some(e.message)),
            }
        });
    };
    let desktop = {
        let navigate = navigate.clone();
        move |_| {
            let navigate = navigate.clone();
            connect(id, ConnectMode::Desktop, busy, error, move |p| {
                navigate(&p, Default::default())
            })
        }
    };
    view! {
        <section class="card head">
            <div class="title">
                <span class="dot big" class:on=m.online></span>
                <h1>{m.info.hostname.clone()}</h1>
                <span class="muted">{if m.online { "online".to_string() } else { format!("offline, seen {}", util::ago(m.last_seen)) }}</span>
            </div>
            <div class="actions">
                <button class="primary" disabled=move || !ready || busy.get() on:click=desktop
                    title=if ready { "Open the remote desktop (Kyber)" } else { "No desktop available" }>"Desktop"</button>
                <A href=format!("/machines/{id}/shell") attr:class="button">"Shell"</A>
                <A href=format!("/machines/{id}/files") attr:class="button">"Files"</A>
                <Show when=move || can_install>
                    <button on:click=install>"Install Kyber"</button>
                </Show>
            </div>
            {move || install_msg.get().map(|e| view! { <p class="muted">{e}</p> })}
            <dl class="facts">
                <dt>"System"</dt><dd>{util::os_label(&m)}" ("{m.info.arch.clone()}")"</dd>
                <dt>"Agent"</dt><dd>{m.info.agent_version.clone()}<span class="muted">" "{m.info.target.clone()}</span></dd>
                <dt>"Address"</dt><dd>{m.remote_addr.clone().unwrap_or_else(|| "-".into())}</dd>
                <dt>"Desktop"</dt><dd>{util::desktop_label(&m)}</dd>
                <dt>"Users"</dt><dd>{status.as_ref().map(|s| s.logged_in_users.join(", ")).filter(|s| !s.is_empty()).unwrap_or_else(|| "nobody".into())}</dd>
                <dt>"Kyber"</dt><dd>{util::kyber_label(&m)}
                    {kyber.as_ref().map(|k| view! {
                        <span class="muted">" port "{k.port}{k.public_host.clone().map(|h| format!(", host {h}"))}
                        {k.managed.as_ref().map(|g| format!(", certificate until {}", util::date(g.cert_expires)))}</span>
                    })}
                    {status.as_ref().and_then(|s| s.kyber_install.clone()).map(|p| view! { <div class="muted">{p}</div> })}
                </dd>
            </dl>
        </section>
        <TagsEditor id=id tags=m.tags.clone()/>
    }
}

#[component]
fn TagsEditor(id: AgentId, tags: Vec<String>) -> impl IntoView {
    let current = RwSignal::new(tags);
    let input = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let known = RwSignal::new(Vec::<TagCount>::new());
    leptos::task::spawn_local(async move {
        if let Ok(t) = api::get::<Vec<TagCount>>("/api/tags").await {
            known.set(t);
        }
    });
    let save = move |tags: Vec<String>| {
        leptos::task::spawn_local(async move {
            match api::send_json(
                "PUT",
                &format!("/api/machines/{id}/tags"),
                &SetTagsRequest { tags: tags.clone() },
            )
            .await
            {
                Ok(()) => {
                    current.set(cc_proto::normalize_tags(&tags).unwrap_or(tags));
                    error.set(None);
                }
                Err(e) => error.set(Some(e.message)),
            }
        });
    };
    let add = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let new: Vec<String> = input
            .get_untracked()
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if new.is_empty() {
            return;
        }
        let mut tags = current.get_untracked();
        tags.extend(new);
        input.set(String::new());
        save(tags);
    };
    view! {
        <section class="card">
            <h2>"Tags"</h2>
            <form class="tags-edit" on:submit=add>
                {move || current.get().into_iter().map(|t| {
                    let t2 = t.clone();
                    view! {
                        <span class="tag">{t.clone()}
                            <button type="button" class="x" aria-label=format!("Remove {t}")
                                on:click=move |_| save(current.get_untracked().into_iter().filter(|x| *x != t2).collect())>"×"</button>
                        </span>
                    }
                }).collect_view()}
                <input placeholder="add tag" bind:value=input list="known-tags" maxlength="64"/>
                <datalist id="known-tags">
                    {move || known.get().into_iter().map(|t| view! { <option value=t.tag/> }).collect_view()}
                </datalist>
            </form>
            {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
        </section>
    }
}

#[component]
fn InventoryCard(id: String) -> impl IntoView {
    let inv = LocalResource::new(move || {
        let id = id.clone();
        async move { api::get::<InventoryResponse>(&format!("/api/machines/{id}/inventory")).await }
    });
    let filter = RwSignal::new(String::new());
    view! {
        <section class="card">
            <h2>"Inventory"</h2>
            <Suspense fallback=|| view! { <p class="muted">"Loading…"</p> }>
            {move || inv.get().map(|r| match r {
                Err(e) => view! { <p class="error">{e.message}</p> }.into_any(),
                Ok(InventoryResponse { inventory: None }) => view! { <p class="muted">"Not reported yet."</p> }.into_any(),
                Ok(InventoryResponse { inventory: Some(i) }) => {
                    let software = i.software.clone();
                    let total = software.len();
                    view! {
                        <p class="muted">"Collected "{util::ago(i.collected_at)}</p>
                        <dl class="facts">
                            <dt>"OS"</dt><dd>{i.os_name.clone()}" "{i.os_version.clone()}</dd>
                            <dt>"Kernel"</dt><dd>{i.kernel.clone()}</dd>
                            <dt>"CPU"</dt><dd>{i.cpu_model.clone()}" ("{i.cpu_cores}" cores)"</dd>
                            <dt>"Memory"</dt><dd>{util::bytes(i.mem_total)}</dd>
                            <dt>"Disks"</dt><dd>{i.disks.iter().map(|d| view! { <div>{d.mount.clone()}" "<span class="muted">{d.fs.clone()}", "{util::bytes(d.total)}</span></div> }).collect_view()}</dd>
                            <dt>"Network"</dt><dd>{i.interfaces.iter().map(|n| view! {
                                <div>{n.name.clone()}" "<span class="muted">{n.addrs.join(", ")}{n.mac.clone().map(|m| format!(" ({m})"))}</span></div>
                            }).collect_view()}</dd>
                        </dl>
                        <h3>"Software "<span class="muted">"("{total}")"</span></h3>
                        <input type="search" placeholder="Filter software" bind:value=filter/>
                        <div class="scroll">
                            <table class="plain">
                                <tbody>
                                {move || {
                                    let f = filter.get().to_lowercase();
                                    software.iter()
                                        .filter(|s| f.is_empty() || s.name.to_lowercase().contains(&f))
                                        .take(500)
                                        .map(|s| view! { <tr><td>{s.name.clone()}</td><td class="muted">{s.version.clone().unwrap_or_default()}</td></tr> })
                                        .collect_view()
                                }}
                                </tbody>
                            </table>
                        </div>
                    }.into_any()
                }
            })}
            </Suspense>
        </section>
    }
}
