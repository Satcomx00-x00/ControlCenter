//! The audit log: who did what, where, and when.

use std::time::Duration;

use cc_proto::AuditEntry;
use leptos::prelude::*;
use leptos_router::components::A;

use super::{api, icons::Icon, ui, util};

/// Icon, sentence and badge style for an audit action. Colour only for
/// changes that matter later: red for deletions and failures, amber for
/// writes and account changes, green for new or updated agents.
pub fn describe(action: &str) -> (&'static str, &'static str, &'static str) {
    match action {
        "login" => ("user", "Signed in", "secondary"),
        "login.failed" => ("shield", "Failed sign-in", "danger"),
        "logout" => ("log-out", "Signed out", "secondary"),
        "shell.open" => ("terminal", "Opened a shell", "outline"),
        "shell.close" => ("terminal", "Closed a shell", "secondary"),
        "files.open" => ("folder-open", "Opened files", "outline"),
        "files.close" => ("folder", "Closed files", "secondary"),
        "files.read" => ("download", "Downloaded a file", "secondary"),
        "files.write" => ("upload", "Uploaded a file", "warning"),
        "files.mkdir" => ("folder-plus", "Created a folder", "secondary"),
        "files.rename" => ("pencil", "Renamed a file", "warning"),
        "files.remove" => ("trash-2", "Deleted a file", "danger"),
        "desktop.open" => ("monitor", "Opened a desktop", "outline"),
        "tags.set" | "tags.bulk" => ("tag", "Changed tags", "secondary"),
        "agent.enroll" => ("plus", "Enrolled a machine", "success"),
        "agent.update" => ("refresh-cw", "Updated an agent", "success"),
        "agent.update.failed" => ("triangle-alert", "Agent update failed", "danger"),
        "agent.pin" | "agent.unpin" => ("shield", "Changed an agent pin", "secondary"),
        "kyber.install" => ("package", "Installed Kyber", "outline"),
        "kyber.cert" | "kyber.pin" => ("shield", "Configured Kyber", "secondary"),
        "operator.upsert" => ("user", "Changed an operator", "warning"),
        "token.create" => ("plus", "Created an enrollment token", "warning"),
        _ => ("circle", "Event", "outline"),
    }
}

fn target_cell(target: Option<String>) -> AnyView {
    let fleet = ui::fleet();
    match target {
        None => view! { <span class="muted">"No machine"</span> }.into_any(),
        Some(t) => match fleet.hostname(&t) {
            Some(h) => {
                view! { <A href=format!("/machines/{t}") attr:class="cell-main">{h}</A> }.into_any()
            }
            None => view! { <span class="mono muted ellipsis">{t}</span> }.into_any(),
        },
    }
}

/// Compact list, for cards.
#[component]
pub fn ActivityFeed(audit: Audit) -> impl IntoView {
    let entries = audit.entries;
    view! {
        {move || audit.error.get().map(|e| view! {
            <ui::ErrorAlert message=format!("Could not load activity: {e}") next="Retrying every 15 seconds."/>
        })}
        {move || match entries.get() {
            None => view! { <ui::Loading what="recent activity" height=120/> }.into_any(),
            Some(list) if list.is_empty() => view! {
                <p class="muted">"Nothing recorded yet. Sign-ins, shells, file changes and tag edits are listed here as they happen."</p>
            }.into_any(),
            Some(list) => view! {
                <div class="list">
                    {list.into_iter().map(|e| {
                        let (icon, text, _) = describe(&e.action);
                        view! {
                            <div class="list-item">
                                <span class="avatar sm"><Icon name=icon class="sm"/></span>
                                <div class="ellipsis" style="flex:1">
                                    <div><span class="cell-main">{e.actor.clone()}</span>" "<span class="muted">{text.to_lowercase()}</span></div>
                                    {e.target.clone().map(|t| view! { <div class="cell-sub ellipsis">{target_cell(Some(t))}</div> })}
                                </div>
                                <span class="small muted" title=util::date(e.ts)>{util::ago(e.ts)}</span>
                            </div>
                        }
                    }).collect_view()}
                </div>
            }.into_any(),
        }}
    }
}

/// The audit query a card polls, and why the last poll failed.
#[derive(Clone, Copy)]
pub struct Audit {
    pub entries: RwSignal<Option<Vec<AuditEntry>>>,
    pub error: RwSignal<Option<String>>,
}

/// Polls `/api/audit` with the given query string every 15 s.
pub fn use_audit(query: String) -> Audit {
    let audit = Audit {
        entries: RwSignal::new(None),
        error: RwSignal::new(None),
    };
    let load = move || {
        let q = query.clone();
        leptos::task::spawn_local(async move {
            match api::get::<Vec<AuditEntry>>(&format!("/api/audit?{q}")).await {
                Ok(l) => {
                    let _ = audit.entries.try_set(Some(l));
                    let _ = audit.error.try_set(None);
                }
                Err(e) => {
                    let _ = audit.error.try_set(Some(e.message));
                }
            }
        });
    };
    load();
    if let Ok(h) = set_interval_with_handle(load, Duration::from_secs(15)) {
        on_cleanup(move || h.clear());
    }
    audit
}

#[component]
pub fn ActivityTable(entries: Vec<AuditEntry>) -> impl IntoView {
    view! {
        <div class="table-wrap">
            <table class="activity">
                <thead><tr>
                    <th>"When"</th><th>"Operator"</th><th>"Action"</th><th>"Machine"</th><th>"Detail"</th>
                </tr></thead>
                <tbody>
                    {entries.into_iter().map(|e| {
                        let (icon, text, badge) = describe(&e.action);
                        view! {
                            <tr>
                                <td class="shrink" title=util::date(e.ts)>
                                    <div>{util::ago(e.ts)}</div>
                                </td>
                                <td class="shrink">
                                    <div class="row">
                                        <span class="avatar sm">{e.actor.chars().next().unwrap_or('?').to_string()}</span>
                                        {e.actor.clone()}
                                    </div>
                                </td>
                                <td class="shrink">
                                    <span class=format!("badge {badge}") title=e.action.clone()><Icon name=icon class="sm"/>{text}</span>
                                </td>
                                <td class="shrink">{target_cell(e.target.clone())}</td>
                                <td><span class="mono muted">{e.detail.clone().unwrap_or_default()}</span></td>
                            </tr>
                        }
                    }).collect_view()}
                </tbody>
            </table>
        </div>
    }
}

#[component]
pub fn ActivityPage() -> impl IntoView {
    let search = RwSignal::new(String::new());
    let entries = RwSignal::new(None::<Vec<AuditEntry>>);
    let more = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let generation = StoredValue::new(0u32);
    const PAGE: usize = 50;

    let load = move |append: bool| {
        let q = search.get_untracked();
        let before = if append {
            entries.with_untracked(|e| e.as_ref().and_then(|e| e.last()).map(|e| e.id))
        } else {
            None
        };
        let mut path = format!("/api/audit?limit={PAGE}&q={}", api::enc(q.trim()));
        if let Some(b) = before {
            path += &format!("&before={b}");
        }
        generation.update_value(|g| *g += 1);
        let mine = generation.get_value();
        leptos::task::spawn_local(async move {
            let r = api::get::<Vec<AuditEntry>>(&path).await;
            if generation.try_get_value() != Some(mine) {
                return;
            }
            match r {
                Ok(l) => {
                    let _ = more.try_set(l.len() == PAGE);
                    let _ = error.try_set(None);
                    entries.update(|e| match (append, e.as_mut()) {
                        (true, Some(e)) => e.extend(l),
                        _ => *e = Some(l),
                    });
                }
                Err(e) => {
                    let _ = error.try_set(Some(e.message));
                }
            }
        });
    };
    let typed = StoredValue::new(0u32);
    Effect::new(move |_| {
        search.track();
        typed.update_value(|n| *n += 1);
        let mine = typed.get_value();
        set_timeout(
            move || {
                if typed.try_get_value() == Some(mine) {
                    load(false);
                }
            },
            Duration::from_millis(250),
        );
    });

    view! {
        <div class="page">
            <div class="page-head">
                <div>
                    <h1>"Activity"</h1>
                    <p class="desc">"Every sign-in, session and change, newest first."</p>
                </div>
                <span class="spacer"></span>
                <button class="btn outline sm" on:click=move |_| load(false)><Icon name="refresh-cw"/>"Refresh"</button>
            </div>
            <div class="field" style="max-width:420px">
                <label class="label" for="activity-filter">"Filter"</label>
                <div class="input-icon">
                    <Icon name="search"/>
                    <input id="activity-filter" class="input sm" type="search"
                        placeholder="Operator, action, machine id, path" bind:value=search/>
                </div>
            </div>
            {move || error.get().map(|e| view! {
                <ui::ErrorAlert message=format!("Could not load the audit log: {e}") next="Use Refresh to try again."/>
            })}
            {move || match entries.get() {
                None => view! { <ui::Loading what="the audit log" height=320/> }.into_any(),
                Some(l) if l.is_empty() && search.with(|s| s.trim().is_empty()) => view! {
                    <div class="card"><ui::EmptyState icon="activity" title="Nothing recorded yet".into()>
                        "Sign-ins, shells, file changes and tag edits are listed here as they happen."
                    </ui::EmptyState></div>
                }.into_any(),
                Some(l) if l.is_empty() => view! {
                    <div class="card"><ui::EmptyState icon="search" title="No event matches this filter".into()>
                        <button class="btn outline sm" on:click=move |_| search.set(String::new())>"Clear the filter"</button>
                    </ui::EmptyState></div>
                }.into_any(),
                Some(l) => view! { <ActivityTable entries=l/> }.into_any(),
            }}
            <Show when=move || more.get()>
                <div class="row" style="justify-content:center">
                    <button class="btn outline sm" on:click=move |_| load(true)>"Load older events"</button>
                </div>
            </Show>
        </div>
    }
}
