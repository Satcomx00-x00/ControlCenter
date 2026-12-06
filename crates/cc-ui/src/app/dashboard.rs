//! Dashboard. Its job: show which machines need the operator, first. The
//! fleet summary and recent activity support that decision; they come second.

use std::collections::BTreeMap;

use cc_proto::{DesktopState, Machine};
use leptos::prelude::*;
use leptos_router::components::A;

use super::{activity, icons::Icon, ui, util};

/// Why a machine needs a look, worst first.
fn attention(m: &Machine, newest_agent: &str) -> Option<(&'static str, String)> {
    if !m.online {
        return Some((
            "danger",
            format!("Offline since {}", util::ago(m.last_seen)),
        ));
    }
    let kyber = m.status.as_ref().and_then(|s| s.kyber.as_ref());
    if let Some(e) = kyber.and_then(|k| k.setup_error.clone()) {
        return Some(("danger", format!("Kyber setup failed: {e}")));
    }
    if kyber.is_some_and(|k| !k.running) {
        return Some(("warning", "Kyber is installed but not running".into()));
    }
    if version_lt(&m.info.agent_version, newest_agent) {
        return Some((
            "warning",
            format!(
                "Agent v{} is older than v{newest_agent}",
                m.info.agent_version
            ),
        ));
    }
    None
}

fn version_key(v: &str) -> Vec<u64> {
    v.split(['.', '-', '+'])
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

fn version_lt(a: &str, b: &str) -> bool {
    version_key(a) < version_key(b)
}

fn counts(items: impl Iterator<Item = String>) -> Vec<(String, usize)> {
    let mut map = BTreeMap::<String, usize>::new();
    for i in items {
        *map.entry(i).or_default() += 1;
    }
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

/// Horizontal bars, titled with the question they answer.
#[component]
fn BarList(question: &'static str, rows: Vec<(String, usize)>, total: usize) -> impl IntoView {
    view! {
        <div class="grid" style="gap:10px">
            <h3>{question}</h3>
            <div class="bar-list">
                {rows.into_iter().map(|(label, n)| {
                    let pct = if total == 0 { 0.0 } else { 100.0 * n as f64 / total as f64 };
                    view! {
                        <div class="bar-row">
                            <span class="ellipsis">{label}</span>
                            <div class="progress neutral" role="img" aria-label=format!("{n} of {total}")>
                                <div style:width=format!("{pct:.1}%")></div>
                            </div>
                            <span class="num">{n}</span>
                        </div>
                    }
                }).collect_view()}
            </div>
        </div>
    }
}

#[component]
pub fn Dashboard() -> impl IntoView {
    let fleet = ui::fleet();
    let audit = activity::use_audit("limit=8".into());
    view! {
        <div class="page">
            <div class="page-head">
                <div>
                    <h1>"Dashboard"</h1>
                    <p class="desc">"Machines that need you come first. Updates every 5 seconds."</p>
                </div>
            </div>
            {move || fleet.error.get().map(|e| view! {
                <ui::ErrorAlert message=format!("Could not load the machine list: {e}") next="Retrying every 5 seconds."/>
            })}
            {move || match fleet.machines.get() {
                None => view! { <ui::Loading what="the machine list" height=240/> }.into_any(),
                Some(list) => view! { <Overview list=list audit=audit/> }.into_any(),
            }}
        </div>
    }
}

#[component]
fn Overview(list: Vec<Machine>, audit: activity::Audit) -> impl IntoView {
    if list.is_empty() {
        return view! {
            <div class="card">
                <ui::EmptyState icon="server" title="No machine enrolled yet".into()>
                    "Create a token with "<code>"cc-server token create"</code>", then run "
                    <code>"cc-agent install"</code>" on each machine. It appears here within seconds."
                </ui::EmptyState>
            </div>
        }
        .into_any();
    }
    let total = list.len();
    let online = list.iter().filter(|m| m.online).count();
    let ready = list.iter().filter(|m| util::desktop_ready(m)).count();
    let newest = list
        .iter()
        .map(|m| m.info.agent_version.clone())
        .max_by(|a, b| version_key(a).cmp(&version_key(b)))
        .unwrap_or_default();
    let mut issues: Vec<(Machine, &'static str, String)> = list
        .iter()
        .filter_map(|m| attention(m, &newest).map(|(k, r)| (m.clone(), k, r)))
        .collect();
    issues.sort_by_key(|(_, k, _)| if *k == "danger" { 0 } else { 1 });
    let issue_count = issues.len();
    let os_rows = counts(list.iter().map(|m| util::os_name(m.info.os).to_string()));
    let agent_rows = counts(list.iter().map(|m| format!("v{}", m.info.agent_version)));
    let desktop_rows = counts(list.iter().map(|m| {
        if !m.online {
            return "Offline".to_string();
        }
        match m.status.as_ref().map(|s| &s.desktop) {
            Some(DesktopState::Active { .. }) => "Someone is logged in",
            Some(DesktopState::LoginScreen { .. }) => "At the login screen",
            Some(DesktopState::Headless) => "No display",
            None => "Not reported",
        }
        .to_string()
    }));

    view! {
        <div class="grid main-side">
            <div class="grid" style="align-content:start">
                <section class="card attention" aria-labelledby="attention-title">
                    <div class="card-header">
                        <div>
                            <h2 id="attention-title">"Needs attention"</h2>
                            <p class="desc">{match issue_count {
                                0 => "Nothing to do.".to_string(),
                                1 => "1 machine".to_string(),
                                n => format!("{n} machines, worst first"),
                            }}</p>
                        </div>
                    </div>
                    <div class="card-content">
                        {if issues.is_empty() {
                            view! {
                                <p class="row muted"><Icon name="circle-check"/>
                                    "Every machine is online, runs the newest agent, and has a healthy Kyber if it has one."</p>
                            }.into_any()
                        } else {
                            view! {
                                <div class="list">
                                    {issues.into_iter().take(10).map(|(m, kind, reason)| view! {
                                        <div class="list-item">
                                            <span class="dot" class:on=m.online></span>
                                            <div class="ellipsis" style="flex:1">
                                                <A href=format!("/machines/{}", m.id) attr:class="cell-main">{m.info.hostname.clone()}</A>
                                                <div class="cell-sub ellipsis">{reason}</div>
                                            </div>
                                            <span class=format!("badge {kind}")>{if kind == "danger" { "Problem" } else { "Check" }}</span>
                                        </div>
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }}
                    </div>
                </section>
                <section class="card" aria-labelledby="recent-title">
                    <div class="card-header">
                        <div><h2 id="recent-title">"Recent activity"</h2><p class="desc">"The last 8 audit events"</p></div>
                        <span class="spacer"></span>
                        <A href="/activity" attr:class="btn outline sm">"Full log"</A>
                    </div>
                    <div class="card-content">
                        <activity::ActivityFeed audit=audit/>
                    </div>
                </section>
            </div>
            <section class="card" aria-labelledby="fleet-title" style="align-self:start">
                <div class="card-header"><h2 id="fleet-title">"Fleet"</h2></div>
                <div class="card-content grid" style="gap:24px">
                    <div class="summary">
                        <div><div class="num">{total}</div><div class="small muted">"enrolled"</div></div>
                        <div><div class="num">{online}</div><div class="small muted">"online"</div></div>
                        <div><div class="num">{ready}</div><div class="small muted">"desktop ready"</div></div>
                    </div>
                    <BarList question="Which systems?" rows=os_rows total=total/>
                    <BarList question="Which agent versions?" rows=agent_rows total=total/>
                    <BarList question="Is anyone at the screen?" rows=desktop_rows total=total/>
                </div>
            </section>
        </div>
    }
    .into_any()
}
