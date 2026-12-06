//! The web UI, embedded at build time (see build.rs). Hashed asset names are
//! cached for a year; index.html is revalidated on every load.

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};

pub struct UiFile {
    pub path: &'static str,
    pub data: &'static [u8],
    pub gzip: Option<&'static [u8]>,
}

include!(concat!(env!("OUT_DIR"), "/ui_files.rs"));

const NOT_BUILT: &str = "<!DOCTYPE html><meta charset=utf-8><title>Control Center</title>\
<body style=\"font-family:system-ui;max-width:40em;margin:4em auto\"><h1>Control Center</h1>\
<p>This server was built without its web UI. Build it with <code>trunk build --release</code> in \
<code>crates/cc-ui</code>, then rebuild <code>cc-server</code>. The API is available at \
<code>/api</code>.</p>";

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "wasm" => "application/wasm",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" | "webmanifest" => "application/json",
        _ => "application/octet-stream",
    }
}

/// trunk names built assets `<name>-<16 hex digits>.<ext>`.
fn is_hashed(path: &str) -> bool {
    let stem = path.rsplit('/').next().unwrap_or(path);
    let stem = stem.split('.').next().unwrap_or(stem);
    let stem = stem.strip_suffix("_bg").unwrap_or(stem);
    stem.rsplit_once('-')
        .is_some_and(|(_, h)| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn security_headers(h: &mut HeaderMap) {
    let csp = format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' {SCRIPT_HASHES}; \
         style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; \
         object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).expect("valid CSP"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}

pub async fn serve(uri: Uri, req_headers: HeaderMap) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") || path == "api" {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({"error": "not found"})),
        )
            .into_response();
    }
    if FILES.is_empty() {
        let mut r = (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            NOT_BUILT,
        )
            .into_response();
        security_headers(r.headers_mut());
        return r;
    }
    let find = |p: &str| FILES.iter().find(|f| f.path == p);
    // Unknown paths without a file extension are UI routes (/machines/...).
    let last = path.rsplit('/').next().unwrap_or("");
    let file = match find(if path.is_empty() { "index.html" } else { path }) {
        Some(f) => f,
        None if !last.contains('.') => match find("index.html") {
            Some(f) => f,
            None => return StatusCode::NOT_FOUND.into_response(),
        },
        None => return StatusCode::NOT_FOUND.into_response(),
    };

    let gzip_ok = req_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|e| e.trim().starts_with("gzip")));
    let (body, gz) = match file.gzip {
        Some(g) if gzip_ok => (g, true),
        _ => (file.data, false),
    };
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(file.path)),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if is_hashed(file.path) {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    if file.gzip.is_some() {
        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if gz {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    security_headers(h);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_names() {
        assert!(is_hashed("cc-ui-0123456789abcdef_bg.wasm"));
        assert!(is_hashed("cc-ui-0123456789abcdef.js"));
        assert!(is_hashed("style-0123456789abcdef.css"));
        assert!(!is_hashed("index.html"));
        assert!(!is_hashed("icon.svg"));
    }
}
