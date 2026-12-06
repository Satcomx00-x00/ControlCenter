//! Live metrics: the agent samples every 2 s only while someone watches.

use std::collections::VecDeque;

use cc_proto::{Metrics, MetricsClientMessage, MetricsServerMessage};
use leptos::prelude::*;

use super::{auth, util, ws::Socket};

const HISTORY: usize = 90; // 3 minutes

/// SVG polyline points for a 100 x 30 box.
fn spark(values: impl Iterator<Item = f64> + Clone, max: f64) -> String {
    let n = values.clone().count().max(2) - 1;
    values
        .enumerate()
        .map(|(i, v)| {
            let x = 100.0 * i as f64 / n as f64;
            let y = 30.0 - 30.0 * (v / max.max(1e-9)).clamp(0.0, 1.0);
            format!("{x:.1},{y:.1}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[component]
fn Spark(points: String) -> impl IntoView {
    view! {
        <svg class="spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
            <polyline points=points/>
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
fn Bar(pct: f64) -> impl IntoView {
    view! {
        <div class="bar" class:warn={pct >= 85.0}>
            <div style:width=format!("{:.1}%", pct.clamp(0.0, 100.0))></div>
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
        <section class="card">
            <h2>"Live"</h2>
            {move || state.get().map(|s| view! { <p class="muted">{s}</p> })}
            {move || history.with(|h| h.back().cloned()).map(|m| {
                let cpu = history.with(|h| spark(h.iter().map(|x| x.cpu as f64), 100.0));
                let mem = history.with(|h| spark(h.iter().map(|x| x.mem_used as f64), m.mem_total as f64));
                let net: Vec<(u64, u64)> = history.with(|h| h.iter().map(|x| (x.net.iter().map(|n| n.rx).sum(), x.net.iter().map(|n| n.tx).sum())).collect());
                let net_max = net.iter().map(|(r, t)| (*r).max(*t)).max().unwrap_or(1) as f64;
                let (rx, tx) = net.last().copied().unwrap_or_default();
                view! {
                    <div class="gauges">
                        <div class="gauge">
                            <div class="label">"CPU"<b>{format!("{:.0}%", m.cpu)}</b></div>
                            <Spark points=cpu/>
                            <div class="cores">
                                {m.cpu_per_core.iter().map(|c| view! { <span style:height=format!("{:.0}%", c.clamp(2.0, 100.0))></span> }).collect_view()}
                            </div>
                        </div>
                        <div class="gauge">
                            <div class="label">"Memory"<b>{format!("{:.0}%", pct(m.mem_used, m.mem_total))}</b></div>
                            <Spark points=mem/>
                            <div class="muted">{util::bytes(m.mem_used)}" of "{util::bytes(m.mem_total)}
                                {(m.swap_total > 0).then(|| format!(", swap {} of {}", util::bytes(m.swap_used), util::bytes(m.swap_total)))}</div>
                        </div>
                        <div class="gauge">
                            <div class="label">"Network"<b>{format!("↓ {}/s ↑ {}/s", util::bytes(rx), util::bytes(tx))}</b></div>
                            <svg class="spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true">
                                <polyline points=spark(net.iter().map(|(r, _)| *r as f64), net_max)/>
                                <polyline class="alt" points=spark(net.iter().map(|(_, t)| *t as f64), net_max)/>
                            </svg>
                        </div>
                    </div>
                    <dl class="facts">
                        <dt>"Uptime"</dt><dd>{util::duration(m.uptime)}</dd>
                        <dt>"Processes"</dt><dd>{m.processes}</dd>
                        {m.load.map(|l| view! { <dt>"Load"</dt><dd>{format!("{:.2} {:.2} {:.2}", l[0], l[1], l[2])}</dd> })}
                    </dl>
                    <div class="disks">
                        {m.disks.iter().map(|d| {
                            let used = d.total.saturating_sub(d.available);
                            view! {
                                <div class="disk">
                                    <span>{d.mount.clone()}</span>
                                    <Bar pct=pct(used, d.total)/>
                                    <span class="muted">{util::bytes(d.available)}" free of "{util::bytes(d.total)}</span>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                }
            })}
        </section>
    }
}
