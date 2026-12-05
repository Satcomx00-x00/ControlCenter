//! Minimal OIDC provider for Kyber controllers.
//!
//! Controllers are configured with this server as their OIDC issuer. They fetch
//! the discovery document and JWKS, then accept RS256 access tokens we sign.
//! There is no browser login flow here: operators already logged in to the
//! Control Center, and the server hands tokens out through `/connect`.

use std::{fs, path::Path};

use anyhow::Context;
use aws_lc_rs::{
    encoding::AsDer,
    rsa::{KeyPair, KeySize},
    signature::KeyPair as _,
};
use axum::{Json, extract::State};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use cc_proto::AgentId;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::AppState;

pub struct OidcKeys {
    enc: EncodingKey,
    kid: String,
    jwk: serde_json::Value,
}

fn pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let body: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).expect("base64 is ascii"))
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        body.join("\n")
    )
}

fn pem_body(pem: &str) -> anyhow::Result<Vec<u8>> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    Ok(STANDARD.decode(body.trim())?)
}

impl OidcKeys {
    /// RSA-2048 signing key in `data_dir/oidc.key` (PKCS#8 PEM), created on first start.
    pub fn load_or_create(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join("oidc.key");
        let key = if path.exists() {
            let der = pem_body(&fs::read_to_string(&path)?)?;
            KeyPair::from_pkcs8(&der).map_err(|e| anyhow::anyhow!("bad OIDC key: {e}"))?
        } else {
            let key = KeyPair::generate(KeySize::Rsa2048)
                .map_err(|e| anyhow::anyhow!("RSA keygen: {e}"))?;
            let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&key)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            crate::pki::write_private(&path, &pem("PRIVATE KEY", der.as_ref()))?;
            tracing::info!("created the OIDC signing key");
            key
        };
        let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&key)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let enc = EncodingKey::from_rsa_pem(pem("PRIVATE KEY", der.as_ref()).as_bytes())
            .context("loading OIDC key")?;
        let public = key.public_key();
        let n = URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero());
        let e = URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero());
        let kid = hex::encode(&Sha256::digest(format!("{n}.{e}").as_bytes())[..8]);
        let jwk = serde_json::json!({ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e });
        Ok(Self { enc, kid, jwk })
    }
}

/// OIDC client id (and token audience) of one machine's controller.
pub fn client_id(agent: AgentId) -> String {
    format!("cc-machine-{agent}")
}

#[derive(Serialize)]
struct AccessClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    azp: &'a str,
    exp: i64,
    iat: i64,
    nbf: i64,
    jti: String,
    preferred_username: &'a str,
}

/// Signs a short-lived access token for `operator` on machine `agent`.
pub fn access_token(
    state: &AppState,
    operator: &str,
    agent: AgentId,
) -> anyhow::Result<(String, i64)> {
    let iss = state.config.external_url();
    let aud = client_id(agent);
    let now = crate::db::now();
    let exp = now + i64::from(state.config.desktop_token_minutes.max(1)) * 60;
    let claims = AccessClaims {
        iss: &iss,
        sub: operator,
        aud: &aud,
        azp: &aud,
        exp,
        iat: now,
        nbf: now - 30,
        jti: uuid::Uuid::new_v4().to_string(),
        preferred_username: operator,
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(state.oidc.kid.clone());
    Ok((encode(&header, &claims, &state.oidc.enc)?, exp))
}

pub async fn discovery(State(state): State<AppState>) -> Json<serde_json::Value> {
    let iss = state.config.external_url();
    Json(serde_json::json!({
        "issuer": iss,
        "jwks_uri": format!("{iss}/oidc/jwks"),
        // No interactive flow is offered; these satisfy discovery parsers.
        "authorization_endpoint": format!("{iss}/oidc/authorize"),
        "token_endpoint": format!("{iss}/oidc/token"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
    }))
}

pub async fn jwks(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "keys": [state.oidc.jwk] }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trip_and_jwk() {
        let dir = std::env::temp_dir().join(format!("cc-oidc-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let a = OidcKeys::load_or_create(&dir).unwrap();
        let b = OidcKeys::load_or_create(&dir).unwrap();
        assert_eq!(a.kid, b.kid, "key is persisted");
        assert_eq!(a.jwk["e"], "AQAB");
        fs::remove_dir_all(dir).ok();
    }
}
