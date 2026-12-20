//! Dev CA for Keyden mTLS (ADR-0008).
//!
//! `rcgen`-backed certificate authority for local development and tests.
//! Production issuance is delegated to cert-manager / Vault PKI / SPIRE —
//! this module exists so `keyden-server` and `keyden` CLI work with real
//! mTLS out of the box without external services.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    Rcgen(String),
    #[error("io error on {0}: {1}")]
    Io(std::path::PathBuf, std::io::Error),
    #[error("invalid name '{0}': must be non-empty alphanumeric/dash")]
    BadName(String),
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A development certificate authority.
pub struct DevCa {
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
    cert_pem: String,
    key_pem: String,
}

/// An issued leaf certificate + private key (PEM).
#[derive(Debug)]
pub struct LeafCert {
    pub cert_pem: String,
    pub key_pem: String,
}

impl std::fmt::Debug for DevCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevCa").finish_non_exhaustive()
    }
}

impl DevCa {
    /// Create a new self-signed dev root CA.
    pub fn generate() -> Result<Self, PkiError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, "Keyden Dev CA");
        dn.push(DnType::OrganizationName, "Keyfort (dev)");
        params.distinguished_name = dn;

        let key = KeyPair::generate().map_err(|e| PkiError::Rcgen(e.to_string()))?;
        let cert = params
            .self_signed(&key)
            .map_err(|e| PkiError::Rcgen(e.to_string()))?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();

        Ok(Self {
            ca_cert: cert,
            ca_key: key,
            cert_pem,
            key_pem,
        })
    }

    /// Load an existing dev CA from `ca.crt` + `ca.key` PEM files.
    pub fn load(dir: &Path) -> Result<Self, PkiError> {
        let read = |name: &str| -> Result<String, PkiError> {
            std::fs::read_to_string(dir.join(name)).map_err(|e| PkiError::Io(dir.join(name), e))
        };
        let cert_pem = read("ca.crt")?;
        let key_pem = read("ca.key")?;
        // Parse the CA cert into params (DN, key usages, SKI method) and
        // rebuild a signing Certificate from them + the CA key. The leaf's
        // issuer DN/AKI will match the real CA — chain verification works.
        let ca_params = CertificateParams::from_ca_cert_pem(&cert_pem)
            .map_err(|e| PkiError::Rcgen(format!("ca.crt: {e}")))?;
        let ca_key =
            KeyPair::from_pem(&key_pem).map_err(|e| PkiError::Rcgen(format!("ca.key: {e}")))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| PkiError::Rcgen(format!("ca.key: {e}")))?;
        Ok(Self {
            ca_cert,
            ca_key,
            cert_pem,
            key_pem,
        })
    }

    /// Issue a leaf cert for a workload. `sans` may include DNS names,
    /// IPs, or SPIFFE URI SANs (`spiffe://trust-domain/path`).
    pub fn issue(&self, cn: &str, sans: Vec<SanType>) -> Result<LeafCert, PkiError> {
        if !valid_name(cn) {
            return Err(PkiError::BadName(cn.to_string()));
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            dn
        };
        params.subject_alt_names = sans;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        // Short-ish validity for dev; real deployments use hours/days via CA.
        let key = KeyPair::generate().map_err(|e| PkiError::Rcgen(e.to_string()))?;
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|e| PkiError::Rcgen(e.to_string()))?;
        Ok(LeafCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }

    /// Issue a server cert valid for the given DNS names.
    pub fn issue_server(&self, dns_names: &[&str]) -> Result<LeafCert, PkiError> {
        let sans = dns_names
            .iter()
            .filter_map(|n| {
                n.parse::<std::net::IpAddr>()
                    .ok()
                    .map(SanType::IpAddress)
                    .or_else(|| rcgen::Ia5String::try_from(*n).ok().map(SanType::DnsName))
            })
            .collect();
        self.issue("keyden-server", sans)
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Persist CA + a server cert + a default client cert into `dir`.
    pub fn init_dir(&self, dir: &Path) -> Result<(), PkiError> {
        std::fs::create_dir_all(dir).map_err(|e| PkiError::Io(dir.to_path_buf(), e))?;
        let write = |name: &str, contents: &str| -> Result<(), PkiError> {
            std::fs::write(dir.join(name), contents).map_err(|e| PkiError::Io(dir.join(name), e))
        };
        write("ca.crt", &self.cert_pem)?;
        write("ca.key", &self.key_pem)?;
        let server = self.issue_server(&["localhost", "127.0.0.1"])?;
        write("server.crt", &server.cert_pem)?;
        write("server.key", &server.key_pem)?;
        let client = self.issue(
            "dev-client",
            vec![SanType::DnsName(
                rcgen::Ia5String::try_from("dev-client").unwrap_or_else(|_| unreachable!()),
            )],
        )?;
        write("client.crt", &client.cert_pem)?;
        write("client.key", &client.key_pem)?;
        Ok(())
    }
}
