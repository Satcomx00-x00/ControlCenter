//! REST calls to `cc-server` (same origin), with the operator's bearer token.

use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestInit, Response};

use super::auth;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn js_err(e: JsValue) -> ApiError {
    ApiError {
        message: e
            .as_string()
            .or_else(|| {
                e.dyn_ref::<js_sys::Error>()
                    .map(|e| String::from(e.message()))
            })
            .unwrap_or_else(|| "network error".into()),
    }
}

/// Sends a request and returns the response body. A 401 ends the login.
async fn send(method: &str, path: &str, body: Option<String>) -> Result<String, ApiError> {
    let opts = RequestInit::new();
    opts.set_method(method);
    let headers = Headers::new().map_err(js_err)?;
    if let Some(t) = auth::token() {
        headers
            .set("Authorization", &format!("Bearer {t}"))
            .map_err(js_err)?;
    }
    if let Some(b) = &body {
        headers
            .set("Content-Type", "application/json")
            .map_err(js_err)?;
        opts.set_body(&JsValue::from_str(b));
    }
    opts.set_headers(&headers);
    let req = Request::new_with_str_and_init(path, &opts).map_err(js_err)?;
    let window = web_sys::window().expect("window");
    let resp: Response = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|_| ApiError {
            message: "cannot reach the server".into(),
        })?
        .unchecked_into();
    let text = JsFuture::from(resp.text().map_err(js_err)?)
        .await
        .map_err(js_err)?
        .as_string()
        .unwrap_or_default();
    let status = resp.status();
    if resp.ok() {
        return Ok(text);
    }
    if status == 401 && auth::token().is_some() && path != "/api/login" {
        auth::expired();
    }
    let message = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if text.trim().is_empty() {
                format!("request failed ({status})")
            } else {
                text
            }
        });
    Err(ApiError { message })
}

fn parse<T: DeserializeOwned>(text: &str) -> Result<T, ApiError> {
    serde_json::from_str(text).map_err(|e| ApiError {
        message: format!("unexpected answer from the server: {e}"),
    })
}

pub async fn get<T: DeserializeOwned>(path: &str) -> Result<T, ApiError> {
    parse(&send("GET", path, None).await?)
}

pub async fn post<B: Serialize, T: DeserializeOwned>(path: &str, body: &B) -> Result<T, ApiError> {
    let body = serde_json::to_string(body).expect("serializable");
    parse(&send("POST", path, Some(body)).await?)
}

/// For endpoints that answer 204 or a body the caller does not need.
pub async fn send_json<B: Serialize>(method: &str, path: &str, body: &B) -> Result<(), ApiError> {
    let body = serde_json::to_string(body).expect("serializable");
    send(method, path, Some(body)).await.map(|_| ())
}

/// Percent-encodes a query value.
pub fn enc(s: &str) -> String {
    String::from(js_sys::encode_uri_component(s))
}
