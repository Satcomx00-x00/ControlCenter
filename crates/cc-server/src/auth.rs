//! Operator passwords (argon2), operator session tokens (HS256 JWT signed with
//! a server-local key) and random secrets.

use std::{fs, path::Path};

use anyhow::Context;
use argon2::{Argon2, PasswordHasher, PasswordVerifier, password_hash::phc::PasswordHash};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing password: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// 32 random bytes, base64url without padding.
pub fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// Constant-time comparison of two hex digests.
pub fn digest_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: i64,
    pub iat: i64,
    pub aud: String,
}

const AUDIENCE: &str = "cc-operator";

pub struct SessionKeys {
    enc: EncodingKey,
    dec: DecodingKey,
}

impl SessionKeys {
    /// Loads the signing key from `data_dir/session.key`, creating it on first start.
    pub fn load_or_create(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join("session.key");
        let secret = match fs::read_to_string(&path) {
            Ok(s) => s.trim().to_string(),
            Err(_) => {
                let s = random_secret();
                fs::write(&path, &s).with_context(|| format!("writing {}", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                }
                s
            }
        };
        Ok(Self {
            enc: EncodingKey::from_secret(secret.as_bytes())?,
            dec: DecodingKey::from_secret(secret.as_bytes())?,
        })
    }

    pub fn issue(&self, username: &str, hours: u32) -> anyhow::Result<(String, i64)> {
        let iat = crate::db::now();
        let exp = iat + i64::from(hours) * 3600;
        let claims = Claims {
            sub: username.to_string(),
            exp,
            iat,
            aud: AUDIENCE.to_string(),
        };
        Ok((encode(&Header::default(), &claims, &self.enc)?, exp))
    }

    /// Returns the operator name if the token is valid.
    pub fn verify(&self, token: &str) -> Option<String> {
        let mut validation = Validation::default();
        validation.set_audience(&[AUDIENCE]);
        decode::<Claims>(token, &self.dec, &validation)
            .ok()
            .map(|d| d.claims.sub)
    }
}

/// Enrollment token format: `cc1.<secret>.<ca sha256 hex>`. The agent uses the
/// fingerprint to pin the CA; the server only needs the secret.
pub struct EnrollToken<'a> {
    pub secret: &'a str,
}

impl<'a> EnrollToken<'a> {
    pub fn parse(token: &'a str) -> Option<Self> {
        let mut parts = token.split('.');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("cc1"), Some(secret), Some(fp), None) if !secret.is_empty() && fp.len() == 64 => {
                Some(Self { secret })
            }
            _ => None,
        }
    }

    pub fn format(secret: &str, ca_fingerprint: &str) -> String {
        format!("cc1.{secret}.{ca_fingerprint}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_round_trip() {
        let h = hash_password("correct horse").unwrap();
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn enroll_token_round_trip() {
        let fp = "a".repeat(64);
        let s = EnrollToken::format("abc", &fp);
        let t = EnrollToken::parse(&s).unwrap();
        assert_eq!(t.secret, "abc");
        assert!(EnrollToken::parse("cc1.abc").is_none());
    }

    #[test]
    fn session_token_round_trip() {
        let dir = std::env::temp_dir().join(format!("cc-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let keys = SessionKeys::load_or_create(&dir).unwrap();
        let (tok, _) = keys.issue("alice", 1).unwrap();
        assert_eq!(keys.verify(&tok).as_deref(), Some("alice"));
        assert!(keys.verify("garbage").is_none());
        fs::remove_dir_all(dir).ok();
    }
}
