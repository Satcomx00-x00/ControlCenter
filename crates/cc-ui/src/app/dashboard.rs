//! Dashboard: fleet health at a glance.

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
        return Some(("warning", "Kyber installed but not running".into()));
    }
    if version_lt(&m.info.agent_version, newest_agent) {
        return Some((
            "warning",
            format!("Agent {} (newest {newest_agent})", m.info.agent_version),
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

fn counts<'a>(items: impl Iterator<Item = String> + 'a) -> Vec<(String, usize)> {
    let mut map = BTreeMap::<String, usize>::new();
    for i in items {
        *map.entry(i).or_default() += 1;
    }
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

#[component]
fn Stat(
    title: &'static str,
    icon: &'static str,
    value: String,
    children: Children,
) -> impl IntoView {
    view! {
        <div class="card stat">
            <div class="card-header"><h3>{title}</h3><Icon name=icon/></div>
            <div class="card-content">
                <div class="value">{value}</div>
                <div class="small muted">{children()}</div>
            </div>
        </div>
    }
}

#[component]
fn BarList(rows: Vec<(String, usize)>, total: usize) -> impl IntoView {
    if rows.is_empty() {
        return view! { <p class="muted small">"No data."</p> }.into_any();
    }
    view! {
        <div class="bar-list">
            {rows.into_iter().map(|(label, n)| {
                let pct = if total == 0 { 0.0 } else { 100.0 * n as f64 / total as f64 };
                view! {
                    <div class="bar-row">
                        <span class="ellipsis">{label}</span>
                        <div class="progress"><div style:width=format!("{pct:.1}%")></div></div>
                        <span class="num">{n}</span>
                    </div>
                }
            }).collect_view()}
        </div>
    }
    .into_any()
}

#[component]
fn Ring(pct: f64) -> impl IntoView {
    const C: f64 = 2.0 * std::f64::consts::PI * 40.0;
    view! {
        <svg class="ring" viewBox="0 0 100 100" aria-hidden="true">
            <circle class="track" cx="50" cy="50" r="40"/>
            <circle class="val" cx="50" cy="50" r="40" stroke-dasharray=format!("{:.2} {C:.2}", C * pct.clamp(0.0, 100.0) / 100.0)/>
            <text x="50" y="57" text-anchor="middle">{format!("{pct:.0}%")}</text>
        </svg>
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
                    <p class="desc">"Your fleet at a glance. Refreshes every 5 seconds."</p>
                </div>
                <span class="spacer"></span>
                <A href="/machines" attr:class="btn sm"><Icon name="server"/>"Open machines"</A>
            </div>
            {move || match fleet.machines.get() {
                None => view! {
                    <div class="grid stats">
                        {(0..4).map(|_| view! { <div class="skeleton" style="height:118px"></div> }).collect_view()}
                    </div>
                }.into_any(),
                Some(list) => view! { <Overview list=list audit=audit/> }.into_any(),
            }}
        </div>
    }
}

#[component]
fn Overview(
    list: Vec<Machine>,
    audit: RwSignal<Option<Vec<cc_proto::AuditEntry>>>,
) -> impl IntoView {
    let fleet = ui::fleet();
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
    let online_pct = if total == 0 {
        0.0
    } else {
        100.0 * online as f64 / total as f64
    };
    let os_rows = counts(list.iter().map(|m| util::os_name(m.info.os).to_string()));
    let agent_rows = counts(list.iter().map(|m| format!("v{}", m.info.agent_version)));
    let desktop_rows = counts(list.iter().map(|m| {
        if !m.online {
            return "Offline".to_string();
        }
        match m.status.as_ref().map(|s| &s.desktop) {
            Some(DesktopState::Active { .. }) => "Someone logged in",
            Some(DesktopState::LoginScreen { .. }) => "Login screen",
            Some(DesktopState::Headless) => "No display",
            None => "Unknown",
        }
        .to_string()
    }));
    let kyber_count = list
        .iter()
        .filter(|m| m.status.as_ref().is_some_and(|s| s.kyber.is_some()))
        .count();
    let tag_count = fleet.tags.with_untracked(|t| t.len());

    if total == 0 {
        return view! {
            <div class="card">
                <ui::EmptyState icon="server" title="No machine enrolled yet".into()>
                    "Create a token with "<code>"cc-server token create"</code>", then run "
                    <code>"cc-agent install"</code>" on each machine."
                </ui::EmptyState>
            </div>
        }
        .into_any();
    }

    view! {
        <div class="grid stats">
            <Stat title="Machines" icon="server" value=total.to_string()>
                {format!("{tag_count} tags, {kyber_count} with Kyber")}
            </Stat>
            <Stat title="Online" icon="activity" value=format!("{online}")>
                {format!("{online_pct:.0}% of the fleet, {} offline", total - online)}
            </Stat>
            <Stat title="Desktop ready" icon="monitor" value=ready.to_string()>
                "Can stream a desktop now"
            </Stat>
            <Stat title="Needs attention" icon="triangle-alert" value=issue_count.to_string()>
                {if issue_count == 0 { "Everything looks fine".to_string() } else { "Offline, Kyber or agent issues".to_string() }}
            </Stat>
        </div>
        <div class="grid main-side">
            <div class="card">
                <div class="card-header">
                    <div><h2>"Fleet"</h2><p class="desc">"Systems, agent versions and desktop sessions"</p></div>
                </div>
                <div class="card-content">
                    <div class="grid" style="grid-template-columns:auto 1fr;gap:28px;align-items:center">
                        <div style="display:grid;justify-items:center;gap:4px">
                            <Ring pct=online_pct/>
                            <span class="small muted">"online"</span>
                        </div>
                        <BarList rows=os_rows total=total/>
                    </div>
                    <div class="grid two" style="margin-top:24px">
                        <div class="grid" style="gap:12px">
                            <h3>"Agent versions"</h3>
                            <BarList rows=agent_rows total=total/>
                        </div>
                        <div class="grid" style="gap:12px">
                            <h3>"Desktop"</h3>
                            <BarList rows=desktop_rows total=total/>
                        </div>
                    </div>
                </div>
            </div>
            <div class="card">
                <div class="card-header">
                    <div><h2>"Needs attention"</h2><p class="desc">{format!("{issue_count} machine(s)")}</p></div>
                </div>
                <div class="card-content">
                    {if issues.is_empty() {
                        view! { <ui::EmptyState icon="circle-check" title="All clear".into()>"Every machine is online and up to date."</ui::EmptyState> }.into_any()
                    } else {
                        view! {
                            <div class="list">
                                {issues.into_iter().take(8).map(|(m, kind, reason)| view! {
                                    <div class="list-item">
                                        <span class="dot" class:on=m.online></span>
                                        <div class="ellipsis" style="flex:1">
                                            <A href=format!("/machines/{}", m.id) attr:class="cell-main">{m.info.hostname.clone()}</A>
                                            <div class="cell-sub ellipsis">{reason}</div>
                                        </div>
                                        <span class=format!("badge {kind}")>{if kind == "danger" { "Issue" } else { "Warning" }}</span>
                                    </div>
                                }).collect_view()}
                            </div>
                        }.into_any()
                    }}
                </div>
            </div>
        </div>
        <div class="card">
            <div class="card-header">
                <div><h2>"Recent activity"</h2><p class="desc">"Sessions and changes across the fleet"</p></div>
                <span class="spacer"></span>
                <A href="/activity" attr:class="btn outline sm">"View all"</A>
            </div>
            <div class="card-content">
                <activity::ActivityFeed entries=audit/>
            </div>
        </div>
    }
    .into_any()
}
