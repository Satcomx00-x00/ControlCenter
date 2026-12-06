//! File browser running as an OS account on the machine.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
};

use cc_proto::{
    Credentials, DirEntry, EntryKind, FILE_CHUNK_MAX, FileOp, FileReply, FilesClientMessage,
    FilesServerMessage, b64,
};
use futures::channel::oneshot;
use leptos::{html, prelude::*};
use leptos_router::components::A;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::paths::{crumbs, join, parent};

use super::{
    auth,
    icons::Icon,
    machine::{use_id, use_machine},
    ui,
    util::{self, OsLogin},
    ws::{Sender, Socket},
};

type Pending = Rc<RefCell<HashMap<u32, oneshot::Sender<FileReply>>>>;

struct Client {
    sender: Sender,
    next: Cell<u32>,
    pending: Pending,
}

impl Client {
    async fn call(&self, op: FileOp) -> Result<FileReply, String> {
        let id = self.next.get() + 1;
        self.next.set(id);
        let (tx, rx) = oneshot::channel();
        self.pending.borrow_mut().insert(id, tx);
        self.sender.send(&FilesClientMessage::Request { id, op });
        match rx.await {
            Ok(FileReply::Error { message }) => Err(message),
            Ok(r) => Ok(r),
            Err(_) => Err("the file session ended".into()),
        }
    }
}

#[derive(Clone, PartialEq)]
enum Phase {
    Login,
    Connecting,
    Open,
    Ended(String),
}

#[derive(Clone, PartialEq)]
struct Transfer {
    id: u32,
    name: String,
    upload: bool,
    done: u64,
    total: Option<u64>,
    status: Option<Result<(), String>>,
}

fn save_file(name: &str, data: &[u8]) -> Result<(), JsValue> {
    let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(data));
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type("application/octet-stream");
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts)?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)?;
    let doc = web_sys::window()
        .and_then(|w| w.document())
        .ok_or("no document")?;
    let a: web_sys::HtmlAnchorElement = doc.create_element("a")?.unchecked_into();
    a.set_href(&url);
    a.set_download(name);
    a.click();
    set_timeout(
        move || {
            let _ = web_sys::Url::revoke_object_url(&url);
        },
        std::time::Duration::from_secs(60),
    );
    Ok(())
}

#[component]
pub fn FilesPage() -> impl IntoView {
    let id = use_id();
    let (machine, _) = use_machine(id);
    let phase = RwSignal::new(Phase::Login);
    let login_error = RwSignal::new(None::<String>);
    let client = StoredValue::new_local(None::<Rc<Client>>);

    let sep = RwSignal::new('/');
    let roots = RwSignal::new(Vec::<String>::new());
    let home = RwSignal::new(String::new());
    let path = RwSignal::new(String::new());
    let path_input = RwSignal::new(String::new());
    let entries = RwSignal::new(Vec::<DirEntry>::new());
    let list_error = RwSignal::new(None::<String>);
    let loading = RwSignal::new(false);
    let transfers = RwSignal::new(Vec::<Transfer>::new());
    let next_transfer = StoredValue::new(0u32);
    let overwrite = RwSignal::new(false);
    let action = RwSignal::new(None::<(String, String)>); // (kind, name)
    let action_input = RwSignal::new(String::new());
    let upload_ref = NodeRef::<html::Input>::new();

    on_cleanup(move || {
        if let Some(Some(c)) = client.try_get_value() {
            c.sender.close();
        }
    });

    let open_dir = move |p: String| {
        let Some(Some(c)) = client.try_get_value() else {
            return;
        };
        loading.set(true);
        leptos::task::spawn_local(async move {
            match c.call(FileOp::List { path: p.clone() }).await {
                Ok(FileReply::List {
                    path: real,
                    entries: e,
                }) => {
                    path.set(real.clone());
                    path_input.set(real);
                    entries.set(e);
                    list_error.set(None);
                }
                Ok(_) => list_error.set(Some("unexpected reply".into())),
                Err(e) => list_error.set(Some(e)),
            }
            loading.set(false);
        });
    };
    let reload = move || {
        if let Some(p) = path.try_get_untracked() {
            open_dir(p)
        }
    };

    let connect = Callback::new(move |credentials: Credentials| {
        phase.set(Phase::Connecting);
        login_error.set(None);
        let id = id.get_untracked();
        leptos::task::spawn_local(async move {
            let mut sock = match Socket::open(&format!("/api/machines/{id}/files")).await {
                Ok(s) => s,
                Err(e) => {
                    login_error.set(Some(e));
                    return phase.set(Phase::Login);
                }
            };
            sock.send(&FilesClientMessage::Auth {
                token: auth::token().unwrap_or_default(),
                credentials,
            });
            match sock.recv_json::<FilesServerMessage>().await {
                Ok(FilesServerMessage::Opened) => {}
                Ok(FilesServerMessage::Closed { error }) => {
                    login_error.set(Some(
                        error.unwrap_or_else(|| "The file session could not start.".into()),
                    ));
                    return phase.set(Phase::Login);
                }
                Ok(FilesServerMessage::Reply { .. }) => {}
                Err(e) => {
                    login_error.set(Some(e));
                    return phase.set(Phase::Login);
                }
            }
            let pending: Pending = Rc::default();
            let c = Rc::new(Client {
                sender: sock.sender(),
                next: Cell::new(0),
                pending: pending.clone(),
            });
            if client.try_set_value(Some(c.clone())).is_some() {
                return; // the page is gone
            }
            phase.set(Phase::Open);

            // Home directory and roots, then the first listing.
            leptos::task::spawn_local(async move {
                if let Ok(FileReply::Home {
                    home: h,
                    roots: r,
                    separator,
                }) = c.call(FileOp::Home).await
                {
                    sep.set(separator);
                    roots.set(r);
                    home.set(h.clone());
                    open_dir(h);
                }
            });

            let end = loop {
                match sock.recv_json::<FilesServerMessage>().await {
                    Ok(FilesServerMessage::Reply { id, reply }) => {
                        if let Some(tx) = pending.borrow_mut().remove(&id) {
                            let _ = tx.send(reply);
                        }
                    }
                    Ok(FilesServerMessage::Closed { error }) => {
                        break error.unwrap_or_else(|| "The file session ended.".into());
                    }
                    Ok(FilesServerMessage::Opened) => {}
                    Err(e) => break format!("Disconnected: {e}"),
                }
            };
            pending.borrow_mut().clear();
            let _ = client.try_set_value(None);
            let _ = phase.try_set(Phase::Ended(end));
        });
    });

    let new_transfer = move |name: String, upload: bool, total: Option<u64>| -> u32 {
        next_transfer.try_update_value(|n| *n += 1);
        let tid = next_transfer.try_get_value().unwrap_or(0);
        transfers.update(|t| {
            t.insert(
                0,
                Transfer {
                    id: tid,
                    name,
                    upload,
                    done: 0,
                    total,
                    status: None,
                },
            )
        });
        tid
    };
    let progress = move |tid: u32, done: u64, status: Option<Result<(), String>>| {
        let _ = transfers.try_update(|t| {
            if let Some(x) = t.iter_mut().find(|x| x.id == tid) {
                x.done = done;
                if status.is_some() {
                    x.status = status;
                }
            }
        });
    };

    let download = move |e: DirEntry| {
        let Some(c) = client.get_value() else { return };
        let full = join(&path.get_untracked(), &e.name, sep.get_untracked());
        let tid = new_transfer(e.name.clone(), false, Some(e.size));
        leptos::task::spawn_local(async move {
            let mut data = Vec::with_capacity(e.size as usize);
            let result = loop {
                match c
                    .call(FileOp::Read {
                        path: full.clone(),
                        offset: data.len() as u64,
                        len: FILE_CHUNK_MAX,
                    })
                    .await
                {
                    Ok(FileReply::Data { data: chunk, eof }) => {
                        data.extend(b64::decode(&chunk).unwrap_or_default());
                        progress(tid, data.len() as u64, None);
                        if eof {
                            break save_file(&e.name, &data)
                                .map_err(|_| "the browser refused the download".to_string());
                        }
                    }
                    Ok(_) => break Err("unexpected reply".into()),
                    Err(err) => break Err(err),
                }
            };
            progress(tid, data.len() as u64, Some(result));
        });
    };

    let upload = move |_| {
        let (Some(c), Some(input)) = (client.get_value(), upload_ref.get_untracked()) else {
            return;
        };
        let Some(list) = input.files() else { return };
        let files: Vec<web_sys::File> = (0..list.length()).filter_map(|i| list.get(i)).collect();
        input.set_value("");
        let dir = path.get_untracked();
        let separator = sep.get_untracked();
        let replace = overwrite.get_untracked();
        leptos::task::spawn_local(async move {
            for f in files {
                let size = f.size() as u64;
                let tid = new_transfer(f.name(), true, Some(size));
                let target = join(&dir, &f.name(), separator);
                let mut offset = 0u64;
                let result = loop {
                    let end = (offset + FILE_CHUNK_MAX as u64).min(size);
                    let chunk = match f.slice_with_f64_and_f64(offset as f64, end as f64) {
                        Ok(b) => match JsFuture::from(b.array_buffer()).await {
                            Ok(buf) => js_sys::Uint8Array::new(&buf).to_vec(),
                            Err(_) => break Err("cannot read the local file".to_string()),
                        },
                        Err(_) => break Err("cannot read the local file".to_string()),
                    };
                    let op = FileOp::Write {
                        path: target.clone(),
                        offset,
                        data: b64::encode(&chunk),
                        create: offset == 0,
                        overwrite: offset == 0 && replace,
                    };
                    if let Err(e) = c.call(op).await {
                        break Err(e);
                    }
                    offset = end;
                    progress(tid, offset, None);
                    if offset >= size {
                        break Ok(());
                    }
                };
                progress(tid, offset, Some(result));
            }
            reload();
        });
    };

    let run = move |op: FileOp| {
        let Some(c) = client.get_value() else { return };
        leptos::task::spawn_local(async move {
            match c.call(op).await {
                Ok(_) => {
                    action.set(None);
                    reload();
                }
                Err(e) => list_error.set(Some(e)),
            }
        });
    };
    let confirm_action = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some((kind, name)) = action.get_untracked() else {
            return;
        };
        let dir = path.get_untracked();
        let s = sep.get_untracked();
        let value = action_input.get_untracked().trim().to_string();
        match kind.as_str() {
            "mkdir" if !value.is_empty() => run(FileOp::Mkdir {
                path: join(&dir, &value, s),
            }),
            "rename" if !value.is_empty() && value != name => run(FileOp::Rename {
                from: join(&dir, &name, s),
                to: join(&dir, &value, s),
            }),
            "delete" => {
                let recursive = entries.with_untracked(|e| {
                    e.iter().any(|x| x.name == name && x.kind == EntryKind::Dir)
                });
                run(FileOp::Remove {
                    path: join(&dir, &name, s),
                    recursive,
                })
            }
            _ => action.set(None),
        }
    };
    let start_action = move |kind: &str, name: String| {
        action_input.set(if kind == "rename" {
            name.clone()
        } else {
            String::new()
        });
        action.set(Some((kind.to_string(), name)));
    };

    let hostname = move || {
        machine.with(|m| {
            m.as_ref()
                .map(|m| m.info.hostname.clone())
                .unwrap_or_default()
        })
    };
    view! {
        <div class="page">
        <div class="page-head">
            <div>
                <h1>"Files"</h1>
                <p class="desc">{move || format!("Browse {} as the OS account you sign in with.", hostname())}</p>
            </div>
            <span class="spacer"></span>
            <A href=move || format!("/machines/{}", id.get()) attr:class="btn outline sm"><Icon name="arrow-left"/>"Back to machine"</A>
        </div>
        {move || match phase.get() {
            Phase::Login | Phase::Connecting => view! {
                <div style="max-width:440px">
                    <OsLogin machine=id.get_untracked() title="Browse files" error=login_error
                        busy=Signal::derive(move || phase.get() == Phase::Connecting) on_submit=connect/>
                </div>
            }.into_any(),
            Phase::Ended(msg) => view! {
                <div class="alert"><Icon name="wifi-off"/><span style="flex:1">{msg}</span>
                    <button class="btn sm" on:click=move |_| phase.set(Phase::Login)><Icon name="refresh-cw"/>"Reconnect"</button></div>
            }.into_any(),
            Phase::Open => view! {
                <div class="path-bar files-bar">
                    <button class="btn outline sm icon-only" title="Parent folder" aria-label="Parent folder" disabled=move || parent(&path.get(), sep.get()).is_none()
                        on:click=move |_| if let Some(p) = parent(&path.get_untracked(), sep.get_untracked()) { open_dir(p) }><Icon name="arrow-up"/></button>
                    <button class="btn outline sm" on:click=move |_| open_dir(home.get_untracked())><Icon name="house"/>"Home"</button>
                    {move || roots.get().into_iter().map(|r| {
                        let r2 = r.clone();
                        view! { <button class="btn ghost sm mono" on:click=move |_| open_dir(r2.clone())><Icon name="hard-drive"/>{r}</button> }
                    }).collect_view()}
                    <form class="path" on:submit=move |ev: leptos::ev::SubmitEvent| { ev.prevent_default(); open_dir(path_input.get_untracked()) }>
                        <input class="input sm" bind:value=path_input aria-label="Folder path, Enter to open" spellcheck="false"/>
                    </form>
                    <button class="btn outline sm icon-only" title="Refresh" aria-label="Refresh" on:click=move |_| reload()><Icon name="refresh-cw"/></button>
                    <button class="btn outline sm" on:click=move |_| start_action("mkdir", String::new())><Icon name="folder-plus"/>"New folder"</button>
                    <button class="btn sm" on:click=move |_| if let Some(i) = upload_ref.get_untracked() { i.click() }>
                        <Icon name="upload"/>"Upload"
                    </button>
                    <input type="file" multiple node_ref=upload_ref on:change=upload hidden/>
                    <label class="row small"><input type="checkbox" class="checkbox" bind:checked=overwrite/>"Replace existing"</label>
                </div>
                <nav class="crumbs" aria-label="Folder">
                    {move || {
                        let c = crumbs(&path.get(), sep.get());
                        let n = c.len();
                        c.into_iter().enumerate().map(|(i, (label, p))| view! {
                            {(i > 0).then(|| view! { <Icon name="chevron-right" class="sm"/> })}
                            <button class="btn link small" class:current={i + 1 == n} on:click=move |_| open_dir(p.clone())>{label}</button>
                        }).collect_view()
                    }}
                </nav>
                {move || action.get().map(|(kind, name)| view! {
                    <form class="card action" on:submit=confirm_action>
                        <div class="card-content row wrap">
                            {match kind.as_str() {
                                "delete" => view! { <Icon name="trash-2"/><span>"Delete "<b>{name.clone()}</b>"? This cannot be undone."</span> }.into_any(),
                                "rename" => view! { <Icon name="pencil"/><span>"Rename "<b>{name.clone()}</b>" to"</span><input class="input sm" style="width:260px" bind:value=action_input autofocus/> }.into_any(),
                                _ => view! { <Icon name="folder-plus"/><span>"New folder"</span><input class="input sm" style="width:260px" bind:value=action_input autofocus placeholder="name"/> }.into_any(),
                            }}
                            <span class="spacer"></span>
                            <button type="button" class="btn ghost sm" on:click=move |_| action.set(None)>"Cancel"</button>
                            <button class=if kind == "delete" { "btn destructive sm danger" } else { "btn sm" }>{if kind == "delete" { "Delete" } else { "OK" }}</button>
                        </div>
                    </form>
                })}
                {move || list_error.get().map(|e| view! { <div class="alert danger error"><Icon name="triangle-alert"/><span>{e}</span></div> })}
                <Show when=move || !transfers.with(|t| t.is_empty())>
                    <div class="card transfers">
                        <div class="card-header" style="align-items:center">
                            <h3>"Transfers"</h3><span class="spacer"></span>
                            <button class="btn ghost xs" on:click=move |_| transfers.update(|t| t.retain(|x| x.status.is_none()))>"Clear finished"</button>
                        </div>
                        <div class="card-content grid" style="gap:10px">
                        {move || transfers.get().into_iter().take(8).map(|t| {
                            let pct = t.total.filter(|x| *x > 0).map(|x| 100.0 * t.done as f64 / x as f64).unwrap_or(100.0);
                            let failed = matches!(t.status, Some(Err(_)));
                            view! {
                                <div class="transfer">
                                    <Icon name=if t.upload { "upload" } else { "download" } class="sm muted"/>
                                    <span class="ellipsis">{t.name.clone()}</span>
                                    <div class="progress thin" class:danger=failed><div style:width=format!("{pct:.0}%")></div></div>
                                    <span class="small muted">{match &t.status {
                                        None => format!("{} of {}", util::bytes(t.done), util::bytes(t.total.unwrap_or(0))),
                                        Some(Ok(())) => "Done".into(),
                                        Some(Err(e)) => e.clone(),
                                    }}</span>
                                </div>
                            }
                        }).collect_view()}
                        </div>
                    </div>
                </Show>
                <div class="table-wrap">
                <table class="files" class:loading=loading>
                    <thead><tr><th>"Name"</th><th class="right">"Size"</th><th class="hide-sm">"Modified"</th><th class="shrink"></th></tr></thead>
                    <tbody>
                        {move || entries.get().into_iter().map(|e| {
                            let is_dir = e.kind == EntryKind::Dir;
                            let name = e.name.clone();
                            let (n1, n2) = (name.clone(), name.clone());
                            let open = {
                                let e = e.clone();
                                move |_| if is_dir { open_dir(join(&path.get_untracked(), &e.name, sep.get_untracked())) } else { download(e.clone()) }
                            };
                            view! {
                                <tr>
                                    <td><button class="file-name entry" class:dir=is_dir on:click=open
                                        title=if is_dir { "Open" } else { "Download" }>
                                        <Icon name=if is_dir { "folder" } else { "file" } class=if is_dir { "dir" } else { "muted" }/>{name}</button></td>
                                    <td class="right muted small" style="font-variant-numeric:tabular-nums">{if is_dir { String::new() } else { util::bytes(e.size) }}</td>
                                    <td class="muted small hide-sm">{e.modified.map(util::date).unwrap_or_default()}</td>
                                    <td class="shrink">
                                        <div class="row row-actions" style="gap:2px">
                                            <button class="btn ghost xs" title="Rename" aria-label="Rename" on:click=move |_| start_action("rename", n1.clone())><Icon name="pencil" class="sm"/></button>
                                            <button class="btn ghost xs" title="Delete" aria-label="Delete" on:click=move |_| start_action("delete", n2.clone())><Icon name="trash-2" class="sm"/></button>
                                        </div>
                                    </td>
                                </tr>
                            }
                        }).collect_view()}
                    </tbody>
                </table>
                <Show when=move || !loading.get() && entries.with(|e| e.is_empty())>
                    <ui::EmptyState icon="folder-open" title="This folder is empty.".into()>"Upload files or create a folder."</ui::EmptyState>
                </Show>
                </div>
            }.into_any(),
        }}
        </div>
    }
}
