//! Private CA. It signs the server certificate and the Kyber controller
//! certificates. Agents pin it by SHA-256; managed machines and operator
//! devices add it to their trust store. Name constraints limit what it can
//! vouch for, so a stolen CA key cannot impersonate arbitrary sites.

use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::Context;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, CidrSubnet,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, NameConstraints, SanType,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// Controller certificates are valid this long; agents renew 30 days before.
pub const CONTROLLER_CERT_DAYS: i64 = 397;

pub struct Pki {
    pub ca_pem: String,
    pub ca_fingerprint: String,
    issuer: Issuer<'static, KeyPair>,
    permitted: Vec<Permitted>,
    pub server_cert_path: PathBuf,
    pub server_key_path: PathBuf,
}

/// One name-constraint entry.
#[derive(Debug, Clone, PartialEq)]
enum Permitted {
    Dns(String),
    Net(IpAddr, u8),
}

impl Permitted {
    fn parse(s: &str) -> anyhow::Result<Self> {
        if let Some((ip, bits)) = s.split_once('/') {
            let ip: IpAddr = ip.parse().with_context(|| format!("bad network {s}"))?;
            let bits: u8 = bits.parse().with_context(|| format!("bad prefix {s}"))?;
            anyhow::ensure!(
                bits <= if ip.is_ipv4() { 32 } else { 128 },
                "bad prefix {s}"
            );
            Ok(Self::Net(ip, bits))
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            Ok(Self::Net(ip, if ip.is_ipv4() { 32 } else { 128 }))
        } else {
            anyhow::ensure!(
                !s.is_empty() && !s.contains(['/', ' ', '*']),
                "bad DNS name {s}"
            );
            Ok(Self::Dns(s.trim_start_matches('.').to_ascii_lowercase()))
        }
    }

    fn subtree(&self) -> GeneralSubtree {
        match self {
            Self::Dns(d) => GeneralSubtree::DnsName(d.clone()),
            Self::Net(IpAddr::V4(ip), bits) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(*bits)).unwrap_or(0);
                GeneralSubtree::IpAddress(CidrSubnet::V4(ip.octets(), mask.to_be_bytes()))
            }
            Self::Net(IpAddr::V6(ip), bits) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(*bits)).unwrap_or(0);
                GeneralSubtree::IpAddress(CidrSubnet::V6(ip.octets(), mask.to_be_bytes()))
            }
        }
    }

    fn allows(&self, name: &str) -> bool {
        match (self, name.parse::<IpAddr>()) {
            (Self::Net(net, bits), Ok(ip)) => in_network(ip, *net, *bits),
            (Self::Dns(d), Err(_)) => {
                let n = name.to_ascii_lowercase();
                n == *d || n.ends_with(&format!(".{d}"))
            }
            _ => false,
        }
    }
}

fn in_network(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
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

pub fn write_private(path: &Path, contents: &str) -> anyhow::Result<()> {
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn leaf_params(names: &[String], days: i64) -> anyhow::Result<CertificateParams> {
    let mut params = CertificateParams::new(names.to_vec())?;
    // Names go in the SAN only. A host-like CN (e.g. an IP) would be checked
    // against the DNS name constraints by OpenSSL and rejected.
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Control Center TLS");
    params.distinguished_name = dn;
    params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
    params.not_after = OffsetDateTime::now_utc() + Duration::days(days);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

impl Pki {
    /// Loads the CA from `dir`, creating it on first start with name constraints
    /// `permitted`, and (re)issues the server certificate when it is missing or
    /// `names` changed.
    pub fn load_or_create(
        dir: &Path,
        names: &[String],
        permitted: &[String],
    ) -> anyhow::Result<Self> {
        fs::create_dir_all(dir)?;
        let ca_key_path = dir.join("ca.key");
        let ca_cert_path = dir.join("ca.pem");
        let constraints_path = dir.join("ca.permitted");

        let (ca_key, ca_pem, permitted) = if ca_key_path.exists() && ca_cert_path.exists() {
            let key =
                KeyPair::from_pem(&fs::read_to_string(&ca_key_path)?).context("reading CA key")?;
            // The constraints baked into the existing CA win over the config.
            let stored: Vec<String> = fs::read_to_string(&constraints_path)
                .map(|s| {
                    s.lines()
                        .map(str::to_string)
                        .filter(|l| !l.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if !stored.is_empty() && stored != permitted {
                tracing::warn!(?stored, wanted = ?permitted, "ca_permitted differs from the existing CA's constraints; they only apply to a new CA");
            }
            (
                key,
                fs::read_to_string(&ca_cert_path)?,
                if stored.is_empty() {
                    permitted.to_vec()
                } else {
                    stored
                },
            )
        } else {
            let parsed: Vec<Permitted> = permitted
                .iter()
                .map(|p| Permitted::parse(p))
                .collect::<anyhow::Result<_>>()?;
            let mut subtrees: Vec<GeneralSubtree> = parsed.iter().map(Permitted::subtree).collect();
            // A name type without any permitted subtree would be unconstrained:
            // make sure both DNS and IP are listed.
            if !parsed.iter().any(|p| matches!(p, Permitted::Dns(_))) {
                subtrees.push(GeneralSubtree::DnsName("invalid".into()));
            }
            if !parsed.iter().any(|p| matches!(p, Permitted::Net(..))) {
                subtrees.push(GeneralSubtree::IpAddress(CidrSubnet::V4(
                    [0, 0, 0, 0],
                    [255, 255, 255, 255],
                )));
            }
            let key = KeyPair::generate()?;
            let mut params = ca_params();
            params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
            params.not_after = OffsetDateTime::now_utc() + Duration::days(365 * 10);
            params.name_constraints = Some(NameConstraints {
                permitted_subtrees: subtrees,
                excluded_subtrees: vec![],
            });
            let cert = params.self_signed(&key)?;
            write_private(&ca_key_path, &key.serialize_pem())?;
            fs::write(&ca_cert_path, cert.pem())?;
            fs::write(&constraints_path, permitted.join("\n"))?;
            tracing::info!(
                ?permitted,
                "created a new name-constrained CA in {}",
                dir.display()
            );
            (key, cert.pem(), permitted.to_vec())
        };

        let permitted = permitted
            .iter()
            .map(|p| Permitted::parse(p))
            .collect::<anyhow::Result<_>>()?;
        let ca_fingerprint = fingerprint(&ca_pem)?;
        let pki = Self {
            ca_pem,
            ca_fingerprint,
            issuer: Issuer::new(ca_params(), ca_key),
            permitted,
            server_cert_path: dir.join("server.pem"),
            server_key_path: dir.join("server.key"),
        };

        for n in names {
            anyhow::ensure!(
                pki.permits(n),
                "server name {n} is outside the CA's permitted names (ca_permitted)"
            );
        }
        let names_path = dir.join("server.names");
        let wanted = names.join("\n");
        let current = fs::read_to_string(&names_path).unwrap_or_default();
        if current != wanted || !pki.server_cert_path.exists() || !pki.server_key_path.exists() {
            let key = KeyPair::generate()?;
            let cert = leaf_params(names, 825)?.signed_by(&key, &pki.issuer)?;
            fs::write(
                &pki.server_cert_path,
                format!("{}{}", cert.pem(), pki.ca_pem),
            )?;
            write_private(&pki.server_key_path, &key.serialize_pem())?;
            fs::write(&names_path, wanted)?;
            tracing::info!(?names, "issued server certificate");
        }
        Ok(pki)
    }

    pub fn permits(&self, name: &str) -> bool {
        self.permitted.iter().any(|p| p.allows(name))
    }

    /// Signs a controller CSR. Only the public key is taken from the CSR: the
    /// names are `names` (decided by the server), whatever the CSR asks for.
    /// Returns (leaf + CA PEM, expiry unix seconds).
    pub fn sign_controller_csr(
        &self,
        csr_pem: &str,
        names: &[String],
    ) -> anyhow::Result<(String, i64)> {
        anyhow::ensure!(!names.is_empty(), "no names for the controller certificate");
        for n in names {
            anyhow::ensure!(self.permits(n), "{n} is outside the CA's permitted names");
        }
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).context("parsing CSR")?;
        let requested: Vec<String> = csr
            .params
            .subject_alt_names
            .iter()
            .map(|s| match s {
                SanType::DnsName(d) => d.to_string(),
                SanType::IpAddress(ip) => ip.to_string(),
                other => format!("{other:?}"),
            })
            .collect();
        anyhow::ensure!(
            requested == names,
            "CSR names {requested:?} differ from {names:?}"
        );
        let params = leaf_params(names, CONTROLLER_CERT_DAYS)?;
        let expires = params.not_after.unix_timestamp();
        let cert = params.signed_by(&csr.public_key, &self.issuer)?;
        Ok((format!("{}{}", cert.pem(), self.ca_pem), expires))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("cc-pki-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn permitted_matching() {
        let net = Permitted::parse("100.64.0.0/10").unwrap();
        assert!(net.allows("100.82.54.240"));
        assert!(!net.allows("100.128.0.1"));
        assert!(!net.allows("8.8.8.8"));
        let dns = Permitted::parse("corp.example").unwrap();
        assert!(dns.allows("host.corp.example"));
        assert!(dns.allows("corp.example"));
        assert!(!dns.allows("evilcorp.example"));
        assert!(!dns.allows("100.82.54.240"));
    }

    #[test]
    fn signs_only_permitted_csr() {
        let dir = tmp();
        let pki = Pki::load_or_create(
            &dir,
            &["localhost".into()],
            &["localhost".into(), "100.64.0.0/10".into()],
        )
        .unwrap();
        let key = KeyPair::generate().unwrap();
        let csr = CertificateParams::new(vec!["100.82.54.240".to_string()])
            .unwrap()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap();
        let (chain, exp) = pki
            .sign_controller_csr(&csr, &["100.82.54.240".into()])
            .unwrap();
        assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(exp > crate::db::now() + 300 * 86400);
        // Names outside the constraints or different from the CSR are refused.
        assert!(pki.sign_controller_csr(&csr, &["8.8.8.8".into()]).is_err());
        assert!(
            pki.sign_controller_csr(&csr, &["100.64.0.9".into()])
                .is_err()
        );
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn server_name_must_be_permitted() {
        let dir = tmp();
        assert!(Pki::load_or_create(&dir, &["example.org".into()], &["localhost".into()]).is_err());
        fs::remove_dir_all(dir).ok();
    }
}
