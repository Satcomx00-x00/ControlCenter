//! Live metrics: the agent samples every 2 s only while someone watches.

use std::collections::VecDeque;

use cc_proto::{Metrics, MetricsClientMessage, MetricsServerMessage};
use leptos::prelude::*;

use super::{auth, icons::Icon, util, ws::Socket};

const HISTORY: usize = 90; // 3 minutes

/// Line points and the area under them, in a 100 x 30 box.
fn spark(values: &[f64], max: f64) -> (String, String) {
    let n = values.len().max(2) - 1;
    let pts: Vec<String> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = 100.0 * i as f64 / n as f64;
            let y = 30.0 - 29.0 * (v / max.max(1e-9)).clamp(0.0, 1.0);
            format!("{x:.1},{y:.1}")
        })
        .collect();
    let line = pts.join(" ");
    let last_x = 100.0 * (values.len().max(1) - 1) as f64 / n as f64;
    let area = format!("M0,30 L{} L{last_x:.1},30 Z", pts.join(" L"));
    (line, area)
}

#[component]
fn Spark(values: Vec<f64>, max: f64, #[prop(optional)] alt: Option<Vec<f64>>) -> impl IntoView {
    let (line, area) = spark(&values, max);
    let alt = alt.map(|a| spark(&a, max));
    view! {
        <svg class="spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
            <path class="area" d=area/>
            {alt.map(|(l, a)| view! { <path class="area alt" d=a/><polyline class="line alt" points=l/> })}
            <polyline class="line" points=line/>
        </svg>
    }
}

fn pct(used: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        100.0 * used as f64 / total as f64
    }
}

#[component]
fn Progress(pct: f64) -> impl IntoView {
    view! {
        <div class="progress" class:warn={(85.0..95.0).contains(&pct)} class:danger={pct >= 95.0}>
            <div style:width=format!("{:.1}%", pct.clamp(0.0, 100.0))></div>
        </div>
    }
}

#[component]
fn MetricCard(
    title: &'static str,
    icon: &'static str,
    value: String,
    children: Children,
) -> impl IntoView {
    view! {
        <div class="card gauge">
            <div class="card-header" style="justify-content:space-between;align-items:center">
                <h3 class="row muted" style="font-weight:500"><Icon name=icon class="sm"/>{title}</h3>
                <span class="metric-head"><span class="value">{value}</span></span>
            </div>
            <div class="card-content" style="padding-top:12px;display:grid;gap:10px">{children()}</div>
        </div>
    }
}

#[component]
pub fn LiveMetrics(id: String) -> impl IntoView {
    let history = RwSignal::new(VecDeque::<Metrics>::new());
    let state = RwSignal::new(Some("Connecting…".to_string()));
    let alive = StoredValue::new(true);
    on_cleanup(move || {
        let _ = alive.try_set_value(false);
    });
    leptos::task::spawn_local(async move {
        let mut sock = match Socket::open(&format!("/api/machines/{id}/metrics")).await {
            Ok(s) => s,
            Err(e) => return state.set(Some(e)),
        };
        sock.send(&MetricsClientMessage::Auth {
            token: auth::token().unwrap_or_default(),
        });
        // The socket closes when this task ends: stop when the page goes away.
        while alive.try_get_value().unwrap_or(false) {
            match sock.recv_json::<MetricsServerMessage>().await {
                Ok(MetricsServerMessage::Metrics(m)) => {
                    if !alive.try_get_value().unwrap_or(false) {
                        break;
                    }
                    state.set(None);
                    history.update(|h| {
                        h.push_back(m);
                        while h.len() > HISTORY {
                            h.pop_front();
                        }
                    });
                }
                Ok(MetricsServerMessage::Closed { error }) => {
                    if alive.try_get_value().unwrap_or(false) {
                        state.set(Some(error.unwrap_or_else(|| "Metrics stopped.".into())));
                    }
                    break;
                }
                Err(e) => {
                    if alive.try_get_value().unwrap_or(false) {
                        state.set(Some(e));
                    }
                    break;
                }
            }
        }
    });

    view! {
        {move || state.get().map(|s| view! {
            <div class="card"><div class="card-content row muted"><Icon name="refresh-cw" class="sm"/>{s}</div></div>
        })}
        {move || history.with(|h| h.back().cloned()).map(|m| {
            let cpu: Vec<f64> = history.with(|h| h.iter().map(|x| x.cpu as f64).collect());
            let mem: Vec<f64> = history.with(|h| h.iter().map(|x| x.mem_used as f64).collect());
            let net: Vec<(u64, u64)> = history.with(|h| h.iter().map(|x| (x.net.iter().map(|n| n.rx).sum(), x.net.iter().map(|n| n.tx).sum())).collect());
            let net_max = net.iter().map(|(r, t)| (*r).max(*t)).max().unwrap_or(1).max(1024) as f64;
            let (rx, tx) = net.last().copied().unwrap_or_default();
            let cores = m.cpu_per_core.len();
            view! {
                <div class="grid two">
                    <MetricCard title="CPU" icon="cpu" value=format!("{:.0}%", m.cpu)>
                        <Spark values=cpu max=100.0/>
                        <div class="cores" title="Per core">
                            {m.cpu_per_core.iter().map(|c| view! { <span style:height=format!("{:.0}%", c.clamp(3.0, 100.0))></span> }).collect_view()}
                        </div>
                    </MetricCard>
                    <MetricCard title="Memory" icon="memory-stick" value=format!("{:.0}%", pct(m.mem_used, m.mem_total))>
                        <Spark values=mem max=m.mem_total as f64/>
                        <div class="small muted">{util::bytes(m.mem_used)}" of "{util::bytes(m.mem_total)}
                            {(m.swap_total > 0).then(|| format!(" · swap {} of {}", util::bytes(m.swap_used), util::bytes(m.swap_total)))}</div>
                    </MetricCard>
                    <MetricCard title="Network" icon="network" value=format!("{}/s", util::bytes(rx + tx))>
                        <Spark values=net.iter().map(|(r, _)| *r as f64).collect() max=net_max alt=net.iter().map(|(_, t)| *t as f64).collect()/>
                        <div class="row small muted">
                            <span class="dot" style="background:hsl(var(--chart-1))"></span>{format!("in {}/s", util::bytes(rx))}
                            <span class="dot" style="background:hsl(var(--chart-3));margin-left:8px"></span>{format!("out {}/s", util::bytes(tx))}
                        </div>
                    </MetricCard>
                    <MetricCard title="System" icon="clock" value=util::duration(m.uptime)>
                        <dl class="kv">
                            <dt>"Uptime"</dt><dd>{util::duration(m.uptime)}</dd>
                            <dt>"Processes"</dt><dd>{m.processes}</dd>
                            {m.load.map(|l| view! { <dt>"Load"</dt><dd class="mono">{format!("{:.2}  {:.2}  {:.2}", l[0], l[1], l[2])}</dd> })}
                            <dt>"Cores"</dt><dd>{cores}</dd>
                        </dl>
                    </MetricCard>
                </div>
                <div class="card">
                    <div class="card-header"><h2 class="row"><Icon name="hard-drive"/>"Storage"</h2></div>
                    <div class="card-content grid" style="gap:16px">
                        {m.disks.iter().map(|d| {
                            let used = d.total.saturating_sub(d.available);
                            view! {
                                <div class="disk-row">
                                    <div class="top"><span class="cell-main mono">{d.mount.clone()}</span>
                                        <span class="muted">{util::bytes(d.available)}" free of "{util::bytes(d.total)}</span></div>
                                    <Progress pct=pct(used, d.total)/>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                </div>
            }
        })}
    }
}
