//! Machine list: search, filters, tags and bulk tagging.

use std::collections::HashSet;

use cc_proto::{AgentId, Machine, TagCount, TagMachinesRequest};
use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_navigate};

use super::{api, machine::connect, util};

#[component]
pub fn Machines() -> impl IntoView {
    let search = RwSignal::new(String::new());
    let query = RwSignal::new(String::new()); // debounced search
    let os = RwSignal::new(String::new());
    let online = RwSignal::new(String::new());
    let desktop = RwSignal::new(String::new());
    let tag_filter = RwSignal::new(Vec::<String>::new());

    let machines = RwSignal::new(None::<Vec<Machine>>);
    let tags = RwSignal::new(Vec::<TagCount>::new());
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
            let (list, tag_list) = futures::join!(
                api::get::<Vec<Machine>>(&path),
                api::get::<Vec<TagCount>>("/api/tags")
            );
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
            if let Ok(t) = tag_list {
                tags.set(t);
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
            std::time::Duration::from_millis(250),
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
    if let Ok(h) = set_interval_with_handle(load, std::time::Duration::from_secs(5)) {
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

    let bulk_tag = RwSignal::new(String::new());
    let bulk = move |add: bool| {
        let tag = bulk_tag.get_untracked().trim().to_string();
        let ids: Vec<AgentId> = selected.get_untracked().into_iter().collect();
        if tag.is_empty() || ids.is_empty() {
            return;
        }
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
                    load();
                }
                Err(e) => error.set(Some(e.message)),
            }
        });
    };

    let all_selected = move || {
        machines.with(|m| {
            m.as_ref().is_some_and(|m| {
                !m.is_empty() && m.iter().all(|x| selected.with(|s| s.contains(&x.id)))
            })
        })
    };
    let select_all = move |_| {
        let all = all_selected();
        selected.set(if all {
            HashSet::new()
        } else {
            machines.with_untracked(|m| m.iter().flatten().map(|x| x.id).collect())
        });
    };

    view! {
        <section class="toolbar">
            <input class="search" type="search" placeholder="Search name, OS, IP, software, tag…" bind:value=search/>
            <select bind:value=os aria-label="Operating system">
                <option value="">"All systems"</option>
                <option value="windows">"Windows"</option>
                <option value="linux">"Linux"</option>
                <option value="macos">"macOS"</option>
            </select>
            <select bind:value=online aria-label="Online">
                <option value="">"Online and offline"</option>
                <option value="true">"Online"</option>
                <option value="false">"Offline"</option>
            </select>
            <select bind:value=desktop aria-label="Desktop">
                <option value="">"Any desktop state"</option>
                <option value="active">"Someone logged in"</option>
                <option value="login_screen">"Login screen"</option>
                <option value="headless">"No display"</option>
            </select>
        </section>
        <section class="tagbar">
            {move || tags.get().into_iter().map(|t| {
                let name = t.tag.clone();
                let on = {
                    let name = name.clone();
                    move || tag_filter.with(|f| f.iter().any(|x| x.eq_ignore_ascii_case(&name)))
                };
                view! {
                    <button class="tag" class:on=on on:click=move |_| toggle_tag(name.clone())>
                        {t.tag.clone()}<span class="count">{t.machines}</span>
                    </button>
                }
            }).collect_view()}
        </section>
        {move || error.get().map(|e| view! { <p class="error">{e}</p> })}
        <Show when=move || !selected.with(|s| s.is_empty())>
            <section class="bulk">
                <span>{move || format!("{} selected", selected.with(|s| s.len()))}</span>
                <input placeholder="tag" bind:value=bulk_tag list="tag-list"/>
                <button on:click=move |_| bulk(true)>"Add tag"</button>
                <button on:click=move |_| bulk(false)>"Remove tag"</button>
                <button class="ghost" on:click=move |_| selected.set(HashSet::new())>"Clear selection"</button>
                <datalist id="tag-list">
                    {move || tags.get().into_iter().map(|t| view! { <option value=t.tag/> }).collect_view()}
                </datalist>
            </section>
        </Show>
        {move || match machines.get() {
            None => view! { <p class="empty">"Loading…"</p> }.into_any(),
            Some(list) if list.is_empty() => view! {
                <p class="empty">"No machine matches. Enroll one with "<code>"cc-agent install"</code>"."</p>
            }.into_any(),
            Some(list) => view! {
                <table class="machines">
                    <thead><tr>
                        <th class="check"><input type="checkbox" aria-label="Select all" prop:checked=all_selected on:change=select_all/></th>
                        <th>"Machine"</th><th>"System"</th><th>"Desktop"</th><th>"Kyber"</th><th>"Tags"</th><th></th>
                    </tr></thead>
                    <tbody>
                        {list.into_iter().map(|m| view! { <Row m=m selected=selected on_tag=toggle_tag error=error/> }).collect_view()}
                    </tbody>
                </table>
            }.into_any(),
        }}
    }
}

#[component]
fn Row(
    m: Machine,
    selected: RwSignal<HashSet<AgentId>>,
    on_tag: impl Fn(String) + Copy + 'static,
    error: RwSignal<Option<String>>,
) -> impl IntoView {
    let id = m.id;
    let navigate = use_navigate();
    let busy = RwSignal::new(false);
    let users = m
        .status
        .as_ref()
        .map(|s| s.logged_in_users.join(", "))
        .unwrap_or_default();
    let seen = if m.online {
        String::new()
    } else {
        format!("offline, seen {}", util::ago(m.last_seen))
    };
    let online = m.online;
    let ready = util::desktop_ready(&m);
    let desktop = util::desktop_label(&m);
    let kyber = util::kyber_label(&m);
    let hostname = m.info.hostname.clone();
    let os = util::os_name(m.info.os);
    let os_version = m.info.os_version.clone();
    let addr = m.remote_addr.clone().unwrap_or_default();
    let tags = m.tags.clone();
    let on_connect = move |_| {
        let navigate = navigate.clone();
        connect(id, cc_proto::ConnectMode::Auto, busy, error, move |p| {
            navigate(&p, Default::default())
        });
    };
    view! {
        <tr class:offline=!online>
            <td class="check">
                <input type="checkbox" aria-label="Select"
                    prop:checked=move || selected.with(|s| s.contains(&id))
                    on:change=move |_| selected.update(|s| if !s.remove(&id) { s.insert(id); })/>
            </td>
            <td>
                <span class="dot" class:on=online title=if online { "online" } else { "offline" }></span>
                <A href=format!("/machines/{id}") attr:class="name">{hostname}</A>
                <div class="sub">{addr}" "{seen}</div>
            </td>
            <td>{os}<div class="sub">{os_version}</div></td>
            <td>{desktop}<div class="sub">{users}</div></td>
            <td>{kyber}</td>
            <td class="tags">
                {tags.into_iter().map(|t| {
                    let t2 = t.clone();
                    view! { <button class="tag small" on:click=move |_| on_tag(t2.clone())>{t}</button> }
                }).collect_view()}
            </td>
            <td class="actions">
                <button class="primary" disabled=move || !online || busy.get() on:click=on_connect>
                    {if ready { "Connect" } else { "Shell" }}
                </button>
            </td>
        </tr>
    }
}
