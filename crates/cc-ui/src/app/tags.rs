//! Tags: how many machines carry each one, with bulk removal.

use cc_proto::{AgentId, Machine, TagMachinesRequest};
use leptos::prelude::*;
use leptos_router::components::A;

use super::{api, icons::Icon, ui};

#[component]
pub fn TagsPage() -> impl IntoView {
    let fleet = ui::fleet();
    let removing = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let total = move || fleet.machines.with(|m| m.as_ref().map_or(0, |m| m.len()));

    let remove_all = move |_| {
        let Some(tag) = removing.get_untracked() else {
            return;
        };
        busy.set(true);
        leptos::task::spawn_local(async move {
            let r = async {
                let list =
                    api::get::<Vec<Machine>>(&format!("/api/machines?tags={}", api::enc(&tag)))
                        .await?;
                let ids: Vec<AgentId> = list.into_iter().map(|m| m.id).collect();
                api::send_json(
                    "POST",
                    &format!("/api/tags/{}", api::enc(&tag)),
                    &TagMachinesRequest {
                        add: vec![],
                        remove: ids,
                    },
                )
                .await
            }
            .await;
            busy.set(false);
            removing.set(None);
            match r {
                Ok(()) => {
                    ui::toast(format!("Removed \u{201c}{tag}\u{201d} from every machine."));
                    fleet.reload();
                }
                Err(e) => ui::toast_err(e.message),
            }
        });
    };

    view! {
        <div class="page">
            <div class="page-head">
                <div>
                    <h1>"Tags"</h1>
                    <p class="desc">"Labels for grouping machines. Add them on a machine page, or select machines in the list."</p>
                </div>
            </div>
            {move || {
                let tags = fleet.tags.get();
                if tags.is_empty() {
                    return view! {
                        <div class="card">
                            <ui::EmptyState icon="tags" title="No tags yet".into()>
                                "Tag machines by site, role or owner, then filter the list by tag."
                            </ui::EmptyState>
                        </div>
                    }.into_any();
                }
                let total = total();
                view! {
                    <div class="table-wrap">
                        <table>
                            <thead><tr><th>"Tag"</th><th class="right">"Machines"</th><th style="width:40%">"Share of the fleet"</th><th class="shrink"></th></tr></thead>
                            <tbody>
                                {tags.into_iter().map(|t| {
                                    let pct = if total == 0 { 0.0 } else { 100.0 * t.machines as f64 / total as f64 };
                                    let menu = RwSignal::new(None::<ui::Anchor>);
                                    let tag = t.tag.clone();
                                    let href = format!("/machines?tags={}", api::enc(&t.tag));
                                    view! {
                                        <tr>
                                            <td><A href=href.clone() attr:class="badge secondary"><Icon name="tag" class="sm"/>{t.tag.clone()}</A></td>
                                            <td class="right" style="font-variant-numeric:tabular-nums">{t.machines}</td>
                                            <td>
                                                <div class="row">
                                                    <div class="progress thin neutral" style="flex:1"><div style:width=format!("{pct:.1}%")></div></div>
                                                    <span class="small muted" style="width:40px;text-align:right">{format!("{pct:.0}%")}</span>
                                                </div>
                                            </td>
                                            <td class="shrink">
                                                <button class="btn ghost xs icon-only" aria-label=format!("Actions for tag {tag}")
                                                    aria-haspopup="true" aria-expanded=ui::expanded(menu)
                                                    on:click=move |ev| ui::toggle_menu(menu, &ev)><Icon name="ellipsis"/></button>
                                                <ui::Menu state=menu>
                                                    <A href=href.clone() attr:class="menu-item"><Icon name="server"/>"Show machines"</A>
                                                    <div class="menu-sep"></div>
                                                    <button class="menu-item danger" on:click={
                                                        let tag = tag.clone();
                                                        move |_| removing.set(Some(tag.clone()))
                                                    }><Icon name="trash-2"/>"Remove from all machines"</button>
                                                </ui::Menu>
                                            </td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                }.into_any()
            }}
            <ui::Dialog open=Signal::derive(move || removing.get().is_some()) on_close=Callback::new(move |_| removing.set(None)) label="Remove tag">
                <div>
                    <h2>{move || format!("Remove \u{201c}{}\u{201d}?", removing.get().unwrap_or_default())}</h2>
                    <p class="desc">"The tag is taken off every machine that has it. The machines themselves are not changed."</p>
                </div>
                <div class="footer">
                    <button class="btn outline" on:click=move |_| removing.set(None)>"Cancel"</button>
                    <button class="btn destructive" disabled=busy on:click=remove_all>"Remove tag"</button>
                </div>
            </ui::Dialog>
        </div>
    }
}
