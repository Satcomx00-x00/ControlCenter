//! Machine list: data table with search, faceted filters, row actions and
//! bulk tagging.

use std::{collections::HashSet, time::Duration};

use cc_proto::{AgentId, ConnectMode, Machine, TagMachinesRequest};
use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_query_map};
use web_sys::MouseEvent;

use super::{
    api,
    icons::Icon,
    machine::connect,
    ui::{self, Anchor, Menu},
    util,
};

/// A single-choice filter button with a dropdown, like shadcn's faceted filter.
#[component]
fn Facet(
    label: &'static str,
    value: RwSignal<String>,
    options: Vec<(&'static str, &'static str)>,
) -> impl IntoView {
    let menu = RwSignal::new(None::<Anchor>);
    let current = {
        let options = options.clone();
        move || {
            let v = value.get();
            options.iter().find(|(k, _)| *k == v).map(|(_, l)| *l)
        }
    };
    view! {
        <button class="btn outline sm dashed" aria-haspopup="true" aria-expanded=ui::expanded(menu)
            on:click=move |ev: MouseEvent| ui::toggle_menu(menu, &ev)>
            <Icon name="list-filter"/>{label}
            {move || current().map(|l| view! { <span class="sep" style="width:1px;height:16px;background:hsl(var(--border))"></span><span class="badge secondary">{l}</span> })}
        </button>
        <Menu state=menu start=true>
            {options.iter().map(|(k, l)| {
                let k = *k;
                view! {
                    <button class="menu-item" aria-pressed=move || (value.get() == k).to_string()
                        on:click=move |_| value.set(if value.get_untracked() == k { String::new() } else { k.to_string() })>
                        {*l}
                        <span class="check">{move || (value.get() == k).then(|| view! { <Icon name="check" class="sm"/> })}</span>
                    </button>
                }
            }).collect_view()}
            <div class="menu-sep"></div>
            <button class="menu-item" on:click=move |_| value.set(String::new())>"Clear"</button>
        </Menu>
    }
}

#[component]
pub fn Machines() -> impl IntoView {
    let fleet = ui::fleet();
    let initial_tags: Vec<String> = use_query_map()
        .with_untracked(|q| q.get("tags"))
        .map(|t| {
            t.split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let search = RwSignal::new(String::new());
    let query = RwSignal::new(String::new()); // debounced search
    let os = RwSignal::new(String::new());
    let online = RwSignal::new(String::new());
    let desktop = RwSignal::new(String::new());
    let tag_filter = RwSignal::new(initial_tags);

    let machines = RwSignal::new(None::<Vec<Machine>>);
    let error = RwSignal::new(None::<String>);
    let selected = RwSignal::new(HashSet::<AgentId>::new());
    let generation = StoredValue::new(0u32);

    let load = move || {
        let mut params = Vec::new();
        for (k, v) in [
            ("q", query.get_untracked()),
            ("os", os.get_untracked()),
            ("online", online.get_untracked()),
            ("desktop", desktop.get_untracked()),
            ("tags", tag_filter.get_untracked().join(",")),
        ] {
            if !v.trim().is_empty() {
                params.push(format!("{k}={}", api::enc(v.trim())));
            }
        }
        let path = format!("/api/machines?{}", params.join("&"));
        generation.update_value(|g| *g += 1);
        let mine = generation.get_value();
        leptos::task::spawn_local(async move {
            let list = api::get::<Vec<Machine>>(&path).await;
            if generation.try_get_value() != Some(mine) {
                return; // a newer request is under way
            }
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
                    machines.set(Some(l));
                    error.set(None);
                }
                Err(e) => error.set(Some(e.message)),
            }
        });
    };

    // Debounce typing in the search box.
    let typed = StoredValue::new(0u32);
    Effect::new(move |_| {
        let s = search.get();
        typed.update_value(|n| *n += 1);
        let mine = typed.get_value();
        set_timeout(
            move || {
                if typed.try_get_value() == Some(mine) {
                    query.set(s);
                }
            },
            Duration::from_millis(250),
        );
    });
    // Reload when a filter changes, and every 5 s.
    Effect::new(move |_| {
        query.track();
        os.track();
        online.track();
        desktop.track();
        tag_filter.track();
        load();
    });
    if let Ok(h) = set_interval_with_handle(load, Duration::from_secs(5)) {
        on_cleanup(move || h.clear());
    }

    let toggle_tag = move |t: String| {
        tag_filter.update(|f| {
            if let Some(i) = f.iter().position(|x| x.eq_ignore_ascii_case(&t)) {
                f.remove(i);
            } else {
                f.push(t);
            }
        })
    };
    let filtered = move || {
        !search.with(|s| s.is_empty())
            || !os.with(|s| s.is_empty())
            || !online.with(|s| s.is_empty())
            || !desktop.with(|s| s.is_empty())
            || !tag_filter.with(|t| t.is_empty())
    };
    let reset = move |_| {
        search.set(String::new());
        os.set(String::new());
        online.set(String::new());
        desktop.set(String::new());
        tag_filter.set(vec![]);
    };

    let bulk_tag = RwSignal::new(String::new());
    let bulk = move |add: bool| {
        let tag = bulk_tag.get_untracked().trim().to_string();
        let ids: Vec<AgentId> = selected.get_untracked().into_iter().collect();
        if tag.is_empty() || ids.is_empty() {
            return;
        }
        let n = ids.len();
        let body = if add {
            TagMachinesRequest {
                add: ids,
                remove: vec![],
            }
        } else {
            TagMachinesRequest {
                add: vec![],
                remove: ids,
            }
        };
        leptos::task::spawn_local(async move {
            match api::send_json("POST", &format!("/api/tags/{}", api::enc(&tag)), &body).await {
                Ok(()) => {
                    bulk_tag.set(String::new());
                    ui::toast(format!(
                        "{} \u{201c}{tag}\u{201d} {} {n} machine(s).",
                        if add { "Added" } else { "Removed" },
                        if add { "to" } else { "from" }
                    ));
                    load();
                    fleet.reload();
                }
                Err(e) => ui::toast_err(e.message),
            }
        });
    };

    let visible_ids =
        move || machines.with(|m| m.iter().flatten().map(|x| x.id).collect::<Vec<_>>());
    let all_selected = move || {
        let ids = visible_ids();
        !ids.is_empty() && selected.with(|s| ids.iter().all(|i| s.contains(i)))
    };
    let some_selected =
        move || !all_selected() && selected.with(|s| visible_ids().iter().any(|i| s.contains(i)));
    let select_all = move |_| {
        let all = all_selected();
        selected.set(if all {
            HashSet::new()
        } else {
            visible_ids().into_iter().collect()
        });
    };

    view! {
        <div class="page">
            <div class="page-head">
                <div>
                    <h1>"Machines"</h1>
                    <p class="desc">"Every enrolled machine. Search also matches installed software and IP addresses."</p>
                </div>
            </div>
            <div class="row wrap" style="align-items:flex-end">
                <div class="field" style="flex:1 1 260px;max-width:360px">
                    <label class="label" for="machine-search">"Search"</label>
                    <div class="input-icon">
                        <Icon name="search"/>
                        <input id="machine-search" class="input sm search" type="search"
                            placeholder="Name, OS, IP, software or tag" bind:value=search/>
                    </div>
                </div>
                <Facet label="System" value=os options=vec![("windows", "Windows"), ("linux", "Linux"), ("macos", "macOS")]/>
                <Facet label="Status" value=online options=vec![("true", "Online"), ("false", "Offline")]/>
                <Facet label="Desktop" value=desktop options=vec![("active", "Someone logged in"), ("login_screen", "Login screen"), ("headless", "No display")]/>
                <Show when=filtered>
                    <button class="btn ghost sm" on:click=reset>"Reset"<Icon name="x" class="sm"/></button>
                </Show>
            </div>
            <div class="row wrap tagbar">
                {move || fleet.tags.get().into_iter().map(|t| {
                    let name = t.tag.clone();
                    let on = {
                        let name = name.clone();
                        move || tag_filter.with(|f| f.iter().any(|x| x.eq_ignore_ascii_case(&name)))
                    };
                    view! {
                        <button class="badge outline tag" class:on=on.clone() class:secondary=on.clone()
                            aria-pressed=move || on().to_string() title="Show only machines with this tag"
                            on:click=move |_| toggle_tag(name.clone())>
                            <Icon name="tag" class="sm"/>{t.tag.clone()}<span class="muted">{t.machines}</span>
                        </button>
                    }
                }).collect_view()}
            </div>
            {move || error.get().map(|e| view! {
                <ui::ErrorAlert message=format!("Could not load machines: {e}") next="Retrying every 5 seconds."/>
            })}
            {move || match machines.get() {
                None => view! { <ui::Loading what="machines" height=240/> }.into_any(),
                Some(list) if list.is_empty() && filtered() => view! {
                    <div class="card">
                        <ui::EmptyState icon="search" title="No machine matches".into()>
                            <button class="btn outline sm" on:click=reset>"Clear search and filters"</button>
                        </ui::EmptyState>
                    </div>
                }.into_any(),
                Some(list) if list.is_empty() => view! {
                    <div class="card">
                        <ui::EmptyState icon="server" title="No machine enrolled yet".into()>
                            "Create a token with "<code>"cc-server token create"</code>", then run "
                            <code>"cc-agent install"</code>" on the machine."
                        </ui::EmptyState>
                    </div>
                }.into_any(),
                Some(list) => {
                    let n = list.len();
                    view! {
                        <div class="table-wrap">
                            <table class="machines">
                                <thead><tr>
                                    <th class="shrink"><input type="checkbox" class="checkbox" aria-label="Select all"
                                        prop:checked=all_selected prop:indeterminate=some_selected on:change=select_all/></th>
                                    <th>"Machine"</th><th class="hide-sm">"System"</th><th class="hide-sm">"Desktop"</th>
                                    <th class="hide-sm">"Kyber"</th><th class="hide-sm">"Tags"</th><th class="hide-sm">"Agent"</th><th class="shrink"></th>
                                </tr></thead>
                                <tbody>
                                    {list.into_iter().map(|m| view! { <Row m=m selected=selected on_tag=toggle_tag/> }).collect_view()}
                                </tbody>
                            </table>
                        </div>
                        <div class="table-footer">
                            {move || {
                                let s = selected.with(|s| s.len());
                                if s > 0 { format!("{s} of {n} row(s) selected.") } else { format!("{n} machine(s).") }
                            }}
                        </div>
                    }.into_any()
                }
            }}
            <Show when=move || !selected.with(|s| s.is_empty())>
                <div class="bulk-bar">
                    <span class="small"><b>{move || selected.with(|s| s.len())}</b>" selected"</span>
                    <span class="sep" style="width:1px;height:20px;background:hsl(var(--border))"></span>
                    <label class="label small" for="bulk-tag">"Tag"</label>
                    <input id="bulk-tag" class="input sm" placeholder="e.g. paris" bind:value=bulk_tag list="tag-list"
                        on:keydown=move |ev| if ev.key() == "Enter" { bulk(true) }/>
                    <datalist id="tag-list">
                        {move || fleet.tags.get().into_iter().map(|t| view! { <option value=t.tag/> }).collect_view()}
                    </datalist>
                    <button class="btn sm" on:click=move |_| bulk(true)><Icon name="plus"/>"Add tag"</button>
                    <button class="btn outline sm" on:click=move |_| bulk(false)>"Remove tag"</button>
                    <button class="btn ghost sm icon-only" aria-label="Clear selection" on:click=move |_| selected.set(HashSet::new())><Icon name="x"/></button>
                </div>
            </Show>
        </div>
    }
}

/// Badge style and text for the Kyber column.
pub fn kyber_badge(m: &Machine) -> (&'static str, String) {
    match m.status.as_ref().and_then(|s| s.kyber.as_ref()) {
        None => ("outline", "Not installed".into()),
        Some(k) if !k.running => ("warning", "Stopped".into()),
        Some(k) if k.managed.is_some() => ("success", "Ready".into()),
        Some(k) if k.setup_error.is_some() => ("danger", "Setup failed".into()),
        Some(_) => ("outline", "Configuring".into()),
    }
}

#[component]
fn Row(
    m: Machine,
    selected: RwSignal<HashSet<AgentId>>,
    on_tag: impl Fn(String) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let id = m.id;
    let nav = ui::use_nav();
    let busy = RwSignal::new(false);
    let menu = RwSignal::new(None::<Anchor>);
    let users = m
        .status
        .as_ref()
        .map(|s| s.logged_in_users.join(", "))
        .unwrap_or_default();
    let online = m.online;
    let ready = util::desktop_ready(&m);
    let (kyber_class, kyber_text) = kyber_badge(&m);
    let sub = match (&m.remote_addr, online) {
        (Some(a), true) => a.clone(),
        (a, false) => format!(
            "{}seen {}",
            a.as_ref().map(|a| format!("{a} · ")).unwrap_or_default(),
            util::ago(m.last_seen)
        ),
        (None, true) => String::new(),
    };
    let open = move |mode: ConnectMode| connect(id, mode, busy, nav);
    let host = m.info.hostname.clone();
    let host_link = host.clone();
    let desktop = util::desktop_label(&m);
    let os_version = m.info.os_version.clone();
    view! {
        <tr class:selected=move || selected.with(|s| s.contains(&id))>
            <td class="shrink">
                <input type="checkbox" class="checkbox" aria-label="Select"
                    prop:checked=move || selected.with(|s| s.contains(&id))
                    on:change=move |_| selected.update(|s| if !s.remove(&id) { s.insert(id); })/>
            </td>
            <td>
                <div class="row">
                    <span class="dot" class:on=online title=if online { "online" } else { "offline" }></span>
                    <div class="ellipsis">
                        <A href=format!("/machines/{id}") attr:class="cell-main name">{host_link}</A>
                        <div class="cell-sub">{sub}</div>
                    </div>
                </div>
            </td>
            <td class="hide-sm">
                <div class="row">
                    <Icon name=ui::os_icon(m.info.os) class="sm muted"/>
                    <div class="ellipsis" style="max-width:260px">
                        <div>{util::os_name(m.info.os)}</div>
                        <div class="cell-sub ellipsis" title=os_version.clone()>{os_version.clone()}</div>
                    </div>
                </div>
            </td>
            <td class="hide-sm">{desktop}<div class="cell-sub">{users}</div></td>
            <td class="hide-sm"><span class=format!("badge {kyber_class}")>{kyber_text}</span></td>
            <td class="hide-sm">
                <div class="row wrap" style="gap:4px">
                    {m.tags.iter().map(|t| {
                        let t2 = t.clone();
                        view! { <button class="badge secondary" title="Show only machines with this tag" on:click=move |_| on_tag(t2.clone())>{t.clone()}</button> }
                    }).collect_view()}
                </div>
            </td>
            <td class="hide-sm"><span class="mono small muted">{format!("v{}", m.info.agent_version)}</span></td>
            <td class="shrink">
                <div class="row" style="gap:4px">
                    <button class="btn outline xs" disabled=move || !online || busy.get()
                        title=if !online { "Offline" } else if ready { "Open the remote desktop" } else { "No desktop to stream: open a shell" }
                        on:click=move |_| open(if ready { ConnectMode::Auto } else { ConnectMode::Shell })>
                        <Icon name=if ready { "monitor" } else { "terminal" } class="sm"/>
                        {if ready { "Connect" } else { "Shell" }}
                    </button>
                    <button class="btn ghost xs icon-only" aria-label=format!("More actions for {host}") aria-haspopup="true"
                        aria-expanded=ui::expanded(menu) on:click=move |ev: MouseEvent| ui::toggle_menu(menu, &ev)>
                        <Icon name="ellipsis"/>
                    </button>
                </div>
                <Menu state=menu>
                    <div class="menu-label">{host.clone()}</div>
                    <button class="menu-item" disabled=!ready on:click=move |_| open(ConnectMode::Desktop)><Icon name="monitor"/>"Remote desktop"</button>
                    <button class="menu-item" disabled=!online on:click=move |_| open(ConnectMode::Shell)><Icon name="terminal"/>"Shell"</button>
                    <button class="menu-item" disabled=!online on:click=move |_| nav.go(&format!("/machines/{id}/files"))><Icon name="folder"/>"Files"</button>
                    <div class="menu-sep"></div>
                    <A href=format!("/machines/{id}") attr:class="menu-item"><Icon name="external-link"/>"Details"</A>
                    <button class="menu-item" on:click=move |_| {
                        let _ = web_sys::window().map(|w| w.navigator().clipboard().write_text(&id.to_string()));
                        ui::toast("Machine id copied.");
                    }><Icon name="copy"/>"Copy machine id"</button>
                </Menu>
            </td>
        </tr>
    }
}
