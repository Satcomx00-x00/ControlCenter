//! One machine: header with actions, then tabs for the overview (live
//! metrics, details, tags), the inventory and the machine's activity.

use cc_proto::{
    AgentId, ConnectMode, ConnectRequest, ConnectResponse, InventoryResponse, Machine, OsKind,
    SetTagsRequest,
};
use leptos::prelude::*;
use leptos_router::hooks::use_params_map;
use wasm_bindgen::JsValue;
use web_sys::MouseEvent;

use super::{
    activity, api,
    icons::Icon,
    machines::kyber_badge,
    metrics::LiveMetrics,
    ui::{self, Anchor, Menu, Nav},
    util,
};

/// Opens a remote desktop (Kyber web client in a new tab), or the shell page
/// when the server decides the machine has no streamable desktop.
pub fn connect(id: AgentId, mode: ConnectMode, busy: RwSignal<bool>, nav: Nav) {
    if mode == ConnectMode::Shell {
        nav.go(&format!("/machines/{id}/shell"));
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
    leptos::task::spawn_local(async move {
        let r = api::post::<_, ConnectResponse>(
            &format!("/api/machines/{id}/connect"),
            &ConnectRequest { mode },
        )
        .await;
        let _ = busy.try_set(false);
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
                nav.go(&format!("/machines/{id}/shell"));
            }
            Err(e) => {
                if let Some(t) = tab {
                    let _ = t.close();
                }
                ui::toast_err(e.message);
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
                    let _ = machine.try_set(Some(m));
                    let _ = error.try_set(None);
                }
                Err(e) => {
                    let _ = error.try_set(Some(e.message));
                }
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

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Overview,
    Inventory,
    Activity,
}

#[component]
pub fn MachinePage() -> impl IntoView {
    let id = use_id();
    let (machine, error) = use_machine(id);
    let tab = RwSignal::new(Tab::Overview);
    let online = Memo::new(move |_| machine.with(|m| m.as_ref().is_some_and(|m| m.online)));
    let loaded = Memo::new(move |_| machine.with(|m| m.is_some()));
    view! {
        <div class="page">
            {move || error.get().map(|e| view! {
                <ui::ErrorAlert message=format!("Could not load this machine: {e}") next="Retrying every 5 seconds."/>
            })}
            {move || match machine.get() {
                None => view! { <ui::Loading what="the machine" height=96/> }.into_any(),
                Some(m) => view! { <Header m=m/> }.into_any(),
            }}
            <div>
                <div class="tabs" role="tablist">
                    {[(Tab::Overview, "Overview", "layout-dashboard"), (Tab::Inventory, "Inventory", "package"), (Tab::Activity, "Activity", "activity")]
                        .into_iter().map(|(t, label, icon)| view! {
                            <button class="tab" role="tab" class:active=move || tab.get() == t
                                aria-selected=move || (tab.get() == t).to_string() on:click=move |_| tab.set(t)>
                                <Icon name=icon class="sm"/>{label}
                            </button>
                        }).collect_view()}
                </div>
            </div>
            <Show when=move || tab.get() == Tab::Overview>
                <div class="grid main-side">
                    <div class="grid" style="align-content:start">
                        <Show when=move || online.get() fallback=move || view! {
                            <div class="card">
                                <ui::EmptyState icon="wifi-off" title="Offline".into()>
                                    {move || machine.with(|m| m.as_ref().map(|m| format!("Last seen {}. Live metrics resume when it reconnects.", util::ago(m.last_seen))))}
                                </ui::EmptyState>
                            </div>
                        }>
                            <LiveMetrics id=id.get_untracked()/>
                        </Show>
                    </div>
                    <div class="grid" style="align-content:start">
                        {move || machine.get().map(|m| view! { <Details m=m/> })}
                        <Show when=move || loaded.get()>
                            <TagsEditor id=id.get_untracked() tags=machine.with_untracked(|m| m.as_ref().map(|m| m.tags.clone()).unwrap_or_default())/>
                        </Show>
                    </div>
                </div>
            </Show>
            <Show when=move || tab.get() == Tab::Inventory>
                <InventoryCard id=id.get_untracked()/>
            </Show>
            <Show when=move || tab.get() == Tab::Activity>
                <MachineActivity id=id.get_untracked()/>
            </Show>
        </div>
    }
}

#[component]
fn Header(m: Machine) -> impl IntoView {
    let id = m.id;
    let nav = ui::use_nav();
    let busy = RwSignal::new(false);
    let menu = RwSignal::new(None::<Anchor>);
    let ready = util::desktop_ready(&m);
    let has_kyber = m.status.as_ref().is_some_and(|s| s.kyber.is_some());
    let install_blocked = if !m.online {
        Some("The machine is offline")
    } else if m.info.os != OsKind::Windows {
        Some("Automatic install is for Windows only")
    } else if has_kyber {
        Some("Kyber is already installed")
    } else {
        None
    };
    let can_install = install_blocked.is_none();
    let install = move |_| {
        leptos::task::spawn_local(async move {
            match api::send_json(
                "POST",
                &format!("/api/machines/{id}/kyber/install"),
                &serde_json::json!({}),
            )
            .await
            {
                Ok(()) => ui::toast("Kyber installation started."),
                Err(e) => ui::toast_err(e.message),
            }
        });
    };
    let online = m.online;
    view! {
        <div class="machine-head">
            <div class="os-icon"><Icon name=ui::os_icon(m.info.os) class="lg"/></div>
            <div style="min-width:0">
                <div class="row">
                    <h1 class="ellipsis">{m.info.hostname.clone()}</h1>
                    {if online {
                        view! { <span class="badge success">"Online"</span> }.into_any()
                    } else {
                        view! { <span class="badge secondary">{format!("Offline · seen {}", util::ago(m.last_seen))}</span> }.into_any()
                    }}
                </div>
                <p class="muted small">{util::os_label(&m)}" · "{m.remote_addr.clone().unwrap_or_else(|| "no address".into())}</p>
            </div>
            <span class="spacer"></span>
            <div class="row wrap">
                <button class="btn sm" disabled=move || !ready || busy.get()
                    title=if ready { "Open the remote desktop (Kyber)" } else { "No desktop available" }
                    on:click=move |_| connect(id, ConnectMode::Desktop, busy, nav)>
                    <Icon name="monitor"/>"Desktop"
                </button>
                <button class="btn outline sm" disabled=!online title=if online { "" } else { "The machine is offline" }
                    on:click=move |_| nav.go(&format!("/machines/{id}/shell"))><Icon name="terminal"/>"Shell"</button>
                <button class="btn outline sm" disabled=!online title=if online { "" } else { "The machine is offline" }
                    on:click=move |_| nav.go(&format!("/machines/{id}/files"))><Icon name="folder"/>"Files"</button>
                <button class="btn outline sm icon-only" aria-label="More actions" aria-haspopup="true"
                    aria-expanded=ui::expanded(menu) on:click=move |ev: MouseEvent| ui::toggle_menu(menu, &ev)>
                    <Icon name="ellipsis"/>
                </button>
                <Menu state=menu>
                    <button class="menu-item" disabled=!can_install title=install_blocked.unwrap_or("Download and run the pinned Kyber installer on this machine")
                        on:click=install><Icon name="download"/>"Install Kyber"</button>
                    <button class="menu-item" on:click=move |_| {
                        let _ = web_sys::window().map(|w| w.navigator().clipboard().write_text(&id.to_string()));
                        ui::toast("Machine id copied.");
                    }><Icon name="copy"/>"Copy machine id"</button>
                </Menu>
            </div>
        </div>
    }
}

#[component]
fn Details(m: Machine) -> impl IntoView {
    let status = m.status.clone();
    let kyber = status.as_ref().and_then(|s| s.kyber.clone());
    let (kyber_class, kyber_text) = kyber_badge(&m);
    view! {
        <div class="card">
            <div class="card-header"><h2>"Details"</h2></div>
            <div class="card-content">
                <dl class="kv">
                    <dt>"System"</dt><dd>{util::os_label(&m)}<div class="cell-sub">{m.info.arch.clone()}</div></dd>
                    <dt>"Agent"</dt><dd><span class="mono">{format!("v{}", m.info.agent_version)}</span><div class="cell-sub">{m.info.target.clone()}</div></dd>
                    <dt>"Address"</dt><dd class="mono">{m.remote_addr.clone().unwrap_or_else(|| "-".into())}</dd>
                    <dt>"Desktop"</dt><dd>{util::desktop_label(&m)}</dd>
                    <dt>"Users"</dt><dd>{status.as_ref().map(|s| s.logged_in_users.join(", ")).filter(|s| !s.is_empty()).unwrap_or_else(|| "nobody".into())}</dd>
                    <dt>"Kyber"</dt><dd>
                        <span class=format!("badge {kyber_class}") title=util::kyber_label(&m)>{kyber_text}</span>
                        {kyber.as_ref().map(|k| view! {
                            <div class="cell-sub">"port "{k.port}{k.public_host.clone().map(|h| format!(", host {h}"))}
                            {k.managed.as_ref().map(|g| format!(", certificate until {}", util::date(g.cert_expires)))}</div>
                        })}
                        {kyber.as_ref().and_then(|k| k.setup_error.clone()).map(|e| view! { <div class="cell-sub" style="color:hsl(var(--destructive))">{e}</div> })}
                        {status.as_ref().and_then(|s| s.kyber_install.clone()).map(|p| view! { <div class="cell-sub">{p}</div> })}
                    </dd>
                    <dt>"Last seen"</dt><dd>{if m.online { "now".to_string() } else { util::date(m.last_seen) }}</dd>
                    <dt>"Id"</dt><dd class="mono small muted">{m.id.to_string()}</dd>
                </dl>
            </div>
        </div>
    }
}

#[component]
fn TagsEditor(id: String, tags: Vec<String>) -> impl IntoView {
    let fleet = ui::fleet();
    let current = RwSignal::new(tags);
    let input = RwSignal::new(String::new());
    let save = move |tags: Vec<String>| {
        let id = id.clone();
        leptos::task::spawn_local(async move {
            match api::send_json(
                "PUT",
                &format!("/api/machines/{id}/tags"),
                &SetTagsRequest { tags: tags.clone() },
            )
            .await
            {
                Ok(()) => {
                    let _ = current.try_set(cc_proto::normalize_tags(&tags).unwrap_or(tags));
                    fleet.reload();
                }
                Err(e) => ui::toast_err(e.message),
            }
        });
    };
    let save2 = save.clone();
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
        save2(tags);
    };
    let save = StoredValue::new(save);
    view! {
        <div class="card">
            <div class="card-header">
                <div><h2>"Tags"</h2><p class="desc">"Group and filter machines."</p></div>
            </div>
            <div class="card-content">
                <form class="tags-edit row wrap" style="gap:6px" on:submit=add>
                    {move || current.get().into_iter().map(|t| {
                        let t2 = t.clone();
                        view! {
                            <span class="badge secondary tag">{t.clone()}
                                <button type="button" class="x" aria-label=format!("Remove {t}")
                                    on:click=move |_| {
                                        let rest: Vec<String> = current.get_untracked().into_iter().filter(|x| *x != t2).collect();
                                        save.with_value(|f| f(rest));
                                    }><Icon name="x" class="sm"/></button>
                            </span>
                        }
                    }).collect_view()}
                    <label class="sr-only" for="tag-add">"Add a tag"</label>
                    <input id="tag-add" class="input sm" style="width:150px" placeholder="New tag" title="Type a tag, then Enter" bind:value=input list="known-tags" maxlength="64"/>
                    <datalist id="known-tags">
                        {move || fleet.tags.get().into_iter().map(|t| view! { <option value=t.tag/> }).collect_view()}
                    </datalist>
                </form>
            </div>
        </div>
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
        <Suspense fallback=|| view! { <ui::Loading what="the inventory" height=320/> }>
        {move || inv.get().map(|r| match r {
            Err(e) => view! {
                <ui::ErrorAlert message=format!("Could not load the inventory: {}", e.message) next="Open the tab again to retry."/>
            }.into_any(),
            Ok(InventoryResponse { inventory: None }) => view! {
                <div class="card"><ui::EmptyState icon="package" title="No inventory yet".into()>"The agent reports it shortly after connecting."</ui::EmptyState></div>
            }.into_any(),
            Ok(InventoryResponse { inventory: Some(i) }) => {
                let software = i.software.clone();
                let total = software.len();
                view! {
                    <div class="grid two">
                        <div class="card">
                            <div class="card-header"><div><h2>"Hardware"</h2><p class="desc">{format!("Collected {}", util::ago(i.collected_at))}</p></div></div>
                            <div class="card-content">
                                <dl class="kv">
                                    <dt>"OS"</dt><dd>{i.os_name.clone()}" "{i.os_version.clone()}</dd>
                                    <dt>"Kernel"</dt><dd class="mono">{i.kernel.clone()}</dd>
                                    <dt>"CPU"</dt><dd>{i.cpu_model.clone()}<div class="cell-sub">{format!("{} cores, {}", i.cpu_cores, i.arch)}</div></dd>
                                    <dt>"Memory"</dt><dd>{util::bytes(i.mem_total)}</dd>
                                </dl>
                            </div>
                        </div>
                        <div class="card">
                            <div class="card-header"><h2>"Storage and network"</h2></div>
                            <div class="card-content">
                                <dl class="kv">
                                    <dt>"Disks"</dt><dd>{i.disks.iter().map(|d| view! { <div>{d.mount.clone()}" "<span class="muted">{d.fs.clone()}", "{util::bytes(d.total)}</span></div> }).collect_view()}</dd>
                                    <dt>"Network"</dt><dd>{i.interfaces.iter().map(|n| view! {
                                        <div>{n.name.clone()}<div class="cell-sub mono">{n.addrs.join(", ")}{n.mac.clone().map(|m| format!(" ({m})"))}</div></div>
                                    }).collect_view()}</dd>
                                </dl>
                            </div>
                        </div>
                    </div>
                    <div class="card">
                        <div class="card-header">
                            <div><h2>"Software"</h2><p class="desc">{format!("{total} installed packages")}</p></div>
                            <span class="spacer"></span>
                            <div class="input-icon" style="width:260px">
                                <Icon name="search"/>
                                <input class="input sm" type="search" aria-label="Filter software by name"
                                    placeholder="Filter by name" bind:value=filter/>
                            </div>
                        </div>
                        <div class="card-content">
                            <div class="table-wrap" style="max-height:520px">
                                <table class="compact software">
                                    <thead><tr><th>"Name"</th><th>"Version"</th></tr></thead>
                                    <tbody>
                                    {move || {
                                        let f = filter.get().to_lowercase();
                                        software.iter()
                                            .filter(|s| f.is_empty() || s.name.to_lowercase().contains(&f))
                                            .take(500)
                                            .map(|s| view! { <tr><td>{s.name.clone()}</td><td class="mono small muted">{s.version.clone().unwrap_or_default()}</td></tr> })
                                            .collect_view()
                                    }}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </div>
                }.into_any()
            }
        })}
        </Suspense>
    }
}

#[component]
fn MachineActivity(id: String) -> impl IntoView {
    let audit = activity::use_audit(format!("limit=100&target={}", api::enc(&id)));
    let entries = audit.entries;
    view! {
        {move || audit.error.get().map(|e| view! {
            <ui::ErrorAlert message=format!("Could not load activity: {e}") next="Retrying every 15 seconds."/>
        })}
        {move || match entries.get() {
            None => view! { <ui::Loading what="activity" height=240/> }.into_any(),
            Some(l) if l.is_empty() => view! {
                <div class="card"><ui::EmptyState icon="activity" title="Nothing recorded on this machine".into()>"Shells, file changes and desktop sessions opened here are listed as they happen."</ui::EmptyState></div>
            }.into_any(),
            Some(l) => view! { <activity::ActivityTable entries=l/> }.into_any(),
        }}
    }
}
