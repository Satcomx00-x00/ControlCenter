//! Embeds the built web UI (crates/cc-ui/dist, or $CC_UI_DIST) into the
//! binary: every file, a gzip copy of the compressible ones, and the CSP
//! hashes of the inline scripts in index.html. Without a built UI the server
//! still compiles and serves a page explaining how to build it.

use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if e.file_name().to_string_lossy().starts_with('.') {
            continue; // .trunk-lock and the like
        }
        if p.is_dir() {
            walk(root, &p, out);
        } else {
            let rel = p.strip_prefix(root).expect("inside root");
            let rel = rel.to_string_lossy().replace('\\', "/");
            out.push((rel, p));
        }
    }
}

/// Contents of every `<script>` without a `src` attribute.
fn inline_scripts(html: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut rest = html;
    while let Some(i) = rest.find("<script") {
        rest = &rest[i..];
        let Some(close) = rest.find('>') else { break };
        let tag = &rest[..close];
        let body = &rest[close + 1..];
        let Some(end) = body.find("</script>") else {
            break;
        };
        if !tag.contains("src=") {
            out.push(&body[..end]);
        }
        rest = &body[end..];
    }
    out
}

fn main() {
    println!("cargo:rerun-if-env-changed=CC_UI_DIST");
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let dist = env::var_os("CC_UI_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../cc-ui/dist"));
    println!("cargo:rerun-if-changed={}", dist.display());
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("out dir"));

    let mut code = String::from("pub static FILES: &[UiFile] = &[\n");
    let mut hashes = Vec::new();
    if dist.join("index.html").is_file() {
        let mut files = vec![];
        walk(&dist, &dist, &mut files);
        files.sort();
        for (rel, path) in files {
            let data = fs::read(&path).expect("read UI file");
            let compressible = [".html", ".js", ".wasm", ".css", ".svg", ".json"]
                .iter()
                .any(|e| rel.ends_with(e));
            let gz = if compressible && data.len() > 1024 {
                let mut enc =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
                enc.write_all(&data).expect("gzip");
                let gz_path = out_dir.join(format!("ui-{}.gz", rel.replace('/', "_")));
                fs::write(&gz_path, enc.finish().expect("gzip")).expect("write gzip");
                format!("Some(include_bytes!({gz_path:?}))")
            } else {
                "None".into()
            };
            code += &format!(
                "    UiFile {{ path: {rel:?}, data: include_bytes!({path:?}), gzip: {gz} }},\n"
            );
            if rel == "index.html" {
                let html = String::from_utf8_lossy(&data);
                for s in inline_scripts(&html) {
                    hashes.push(format!(
                        "'sha256-{}'",
                        STANDARD.encode(Sha256::digest(s.as_bytes()))
                    ));
                }
            }
        }
    } else {
        println!(
            "cargo:warning=web UI not built ({} missing): cc-server will serve a placeholder page",
            dist.join("index.html").display()
        );
    }
    code += "];\n";
    code += &format!("pub static SCRIPT_HASHES: &str = {:?};\n", hashes.join(" "));
    fs::write(out_dir.join("ui_files.rs"), code).expect("write ui_files.rs");
}
