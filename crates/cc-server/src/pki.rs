//! Private CA: one CA per server, which signs the server certificate (and in
//! step 2 the Kyber controller certificates). Agents pin the CA by its SHA-256.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::Context;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

pub struct Pki {
    pub ca_pem: String,
    pub ca_fingerprint: String,
    issuer: Issuer<'static, KeyPair>,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Control Center CA");
    dn.push(DnType::OrganizationName, "Control Center");
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

/// SHA-256 of the DER of the first certificate in `pem`, lowercase hex.
pub fn fingerprint(pem: &str) -> anyhow::Result<String> {
    let der = pem_to_der(pem).context("CA PEM has no certificate")?;
    Ok(hex::encode(Sha256::digest(der)))
}

fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END CERTIFICATE-----"))
        .collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .ok()
}

fn write_private(path: &Path, contents: &str) -> anyhow::Result<()> {
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

impl Pki {
    /// Loads the CA from `dir`, creating it on first start, and (re)issues the
    /// server certificate when it is missing or `names` changed.
    pub fn load_or_create(dir: &Path, names: &[String]) -> anyhow::Result<Self> {
        fs::create_dir_all(dir)?;
        let ca_key_path = dir.join("ca.key");
        let ca_cert_path = dir.join("ca.pem");

        let (ca_key, ca_pem) = if ca_key_path.exists() && ca_cert_path.exists() {
            let key =
                KeyPair::from_pem(&fs::read_to_string(&ca_key_path)?).context("reading CA key")?;
            (key, fs::read_to_string(&ca_cert_path)?)
        } else {
            let key = KeyPair::generate()?;
            let mut params = ca_params();
            params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
            params.not_after = OffsetDateTime::now_utc() + Duration::days(365 * 10);
            let cert = params.self_signed(&key)?;
            write_private(&ca_key_path, &key.serialize_pem())?;
            fs::write(&ca_cert_path, cert.pem())?;
            tracing::info!("created a new CA in {}", dir.display());
            (key, cert.pem())
        };

        let ca_fingerprint = fingerprint(&ca_pem)?;
        let issuer = Issuer::new(ca_params(), ca_key);
        let pki = Self {
            ca_pem,
            ca_fingerprint,
            issuer,
            server_cert_path: dir.join("server.pem"),
            server_key_path: dir.join("server.key"),
        };

        let names_path = dir.join("server.names");
        let wanted = names.join("\n");
        let current = fs::read_to_string(&names_path).unwrap_or_default();
        if current != wanted || !pki.server_cert_path.exists() || !pki.server_key_path.exists() {
            let (cert, key) = pki.issue(names, 825)?;
            fs::write(&pki.server_cert_path, format!("{cert}{}", pki.ca_pem))?;
            write_private(&pki.server_key_path, &key)?;
            fs::write(&names_path, wanted)?;
            tracing::info!(?names, "issued server certificate");
        }
        Ok(pki)
    }

    /// Issues a TLS server certificate for `names`. Returns (cert PEM, key PEM).
    pub fn issue(&self, names: &[String], days: i64) -> anyhow::Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(names.to_vec())?;
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            names.first().cloned().unwrap_or_default(),
        );
        params.distinguished_name = dn;
        params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + Duration::days(days);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}
