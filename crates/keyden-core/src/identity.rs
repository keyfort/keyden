//! Identity resolution — maps client certificate identities to
//! [`Principal`]s (ADR-0008: cert SAN/SPIFFE ID is the primary workload
//! identity; bearer tokens are the human/CLI fallback).

use keyden_types::{Principal, PrincipalType};
use std::collections::BTreeMap;

/// A parsed SPIFFE ID: `spiffe://trust-domain/path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeId {
    pub trust_domain: String,
    /// Path segments, e.g. `["ns", "payments", "sa", "api"]`.
    pub path: Vec<String>,
}

impl SpiffeId {
    /// Parse per the SPIFFE spec: scheme `spiffe`, non-empty trust domain,
    /// path of non-empty segments. No userinfo/port/query/fragment.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("spiffe://")?;
        if rest.contains('?') || rest.contains('#') || rest.contains('@') {
            return None;
        }
        let (td, path) = rest.split_once('/').unwrap_or((rest, ""));
        if td.is_empty() || td.contains(':') {
            return None;
        }
        let segments: Vec<String> = path
            .split('/')
            .filter(|seg| !seg.is_empty())
            .map(str::to_string)
            .collect();
        if segments.is_empty() {
            return None;
        }
        Some(Self {
            trust_domain: td.to_string(),
            path: segments,
        })
    }

    /// SPIFFE path convention: `ns/<namespace>/sa/<service-account>`.
    /// Returns (namespace, service_account) when present.
    pub fn k8s_identity(&self) -> Option<(String, String)> {
        let get = |key: &str| -> Option<String> {
            self.path
                .windows(2)
                .find(|w| w[0] == key)
                .map(|w| w[1].clone())
        };
        match (get("ns"), get("sa")) {
            (Some(ns), Some(sa)) => Some((ns, sa)),
            _ => None,
        }
    }
}

/// Extract the SPIFFE URI SAN from a list of subjectAltName URI strings.
pub fn spiffe_from_sans(sans: &[String]) -> Option<SpiffeId> {
    sans.iter().find_map(|s| SpiffeId::parse(s))
}

/// Resolve a [`Principal`] from certificate SAN URI strings.
///
/// Priority: SPIFFE URI SAN → workload/agent principal with attributes
/// derived from the SPIFFE path (`ns`, `sa`, `trust_domain`).
/// Non-SPIFFE DNS/IP SANs map to a generic workload principal keyed by
/// the first DNS SAN or CN fallback provided by the caller.
pub fn principal_from_cert_sans(
    uri_sans: &[String],
    dns_sans: &[String],
    cn: Option<&str>,
) -> Option<Principal> {
    if let Some(spiffe) = spiffe_from_sans(uri_sans) {
        let mut attributes = BTreeMap::new();
        attributes.insert("trust_domain".to_string(), spiffe.trust_domain.clone());
        if let Some((ns, sa)) = spiffe.k8s_identity() {
            attributes.insert("namespace".to_string(), ns);
            attributes.insert("service_account".to_string(), sa);
        }
        // SPIFFE workload identity → Agent if path suggests agent, else Workload.
        let is_agent = spiffe
            .path
            .iter()
            .any(|seg| seg == "agent" || seg == "agents");
        return Some(Principal {
            id: format!("spiffe://{}/{}", spiffe.trust_domain, spiffe.path.join("/")),
            principal_type: if is_agent {
                PrincipalType::Agent
            } else {
                PrincipalType::Workload
            },
            attributes,
        });
    }
    // Fallback: first DNS SAN or CN as a generic workload identity.
    let id = dns_sans
        .first()
        .cloned()
        .or_else(|| cn.map(str::to_string))?;
    Some(Principal {
        id,
        principal_type: PrincipalType::Workload,
        attributes: BTreeMap::new(),
    })
}

/// Extract a [`Principal`] directly from a DER-encoded client certificate
/// (e.g. rustls `CertificateDer`). Parses SANs: URI SANs are checked for
/// SPIFFE IDs; DNS SANs and CN are fallbacks.
pub fn principal_from_cert_der(der: &[u8]) -> Option<Principal> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let san = cert.subject_alternative_name().ok().flatten();
    let mut uri_sans = Vec::new();
    let mut dns_sans = Vec::new();
    if let Some(san) = san {
        for name in san.value.general_names.iter() {
            match name {
                x509_parser::extensions::GeneralName::URI(s) => uri_sans.push(s.to_string()),
                x509_parser::extensions::GeneralName::DNSName(s) => dns_sans.push(s.to_string()),
                _ => {}
            }
        }
    }
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);
    principal_from_cert_sans(&uri_sans, &dns_sans, cn.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_parse_valid() {
        let id = SpiffeId::parse("spiffe://keyden.dev/ns/payments/sa/api").unwrap();
        assert_eq!(id.trust_domain, "keyden.dev");
        assert_eq!(id.path, vec!["ns", "payments", "sa", "api"]);
        assert_eq!(
            id.k8s_identity(),
            Some(("payments".to_string(), "api".to_string()))
        );
    }

    #[test]
    fn spiffe_parse_rejects_bad() {
        assert!(SpiffeId::parse("https://example.com").is_none());
        assert!(SpiffeId::parse("spiffe://").is_none());
        assert!(SpiffeId::parse("spiffe://td").is_none());
        assert!(SpiffeId::parse("spiffe://td/path?query=1").is_none());
        assert!(SpiffeId::parse("spiffe://td:443/path").is_none());
    }

    #[test]
    fn principal_from_spiffe_san() {
        let sans = vec!["spiffe://keyden.dev/ns/ml/sa/trainer".to_string()];
        let p = principal_from_cert_sans(&sans, &[], None).unwrap();
        assert_eq!(p.id, "spiffe://keyden.dev/ns/ml/sa/trainer");
        assert_eq!(p.principal_type, PrincipalType::Workload);
        assert_eq!(
            p.attributes.get("namespace").map(String::as_str),
            Some("ml")
        );
        assert_eq!(
            p.attributes.get("service_account").map(String::as_str),
            Some("trainer")
        );
    }

    #[test]
    fn principal_agent_detection() {
        let sans = vec!["spiffe://keyden.dev/ns/prod/agents/research-bot".to_string()];
        let p = principal_from_cert_sans(&sans, &[], None).unwrap();
        assert_eq!(p.principal_type, PrincipalType::Agent);
    }

    #[test]
    fn principal_from_real_cert_der() {
        // End-to-end: pki issues a cert with a SPIFFE URI SAN, we extract
        // the Principal from its DER encoding.
        let ca = keyden_pki::DevCa::generate().unwrap();
        let leaf = ca
            .issue(
                "agent-1",
                vec![
                    rcgen::SanType::DnsName(rcgen::Ia5String::try_from("agent-1").unwrap()),
                    rcgen::SanType::URI(
                        rcgen::Ia5String::try_from("spiffe://keyden.dev/ns/ml/sa/trainer").unwrap(),
                    ),
                ],
            )
            .unwrap();
        let der =
            <rustls_pki_types::CertificateDer as rustls_pki_types::pem::PemObject>::from_pem_slice(
                leaf.cert_pem.as_bytes(),
            )
            .unwrap();
        let p = principal_from_cert_der(&der).unwrap();
        assert_eq!(p.id, "spiffe://keyden.dev/ns/ml/sa/trainer");
        assert_eq!(p.principal_type, PrincipalType::Workload);
        assert_eq!(
            p.attributes.get("namespace").map(String::as_str),
            Some("ml")
        );
    }

    #[test]
    fn principal_dns_fallback() {
        let p = principal_from_cert_sans(&[], &["worker-1".to_string()], None).unwrap();
        assert_eq!(p.id, "worker-1");
        assert_eq!(p.principal_type, PrincipalType::Workload);
        assert!(principal_from_cert_sans(&[], &[], None).is_none());
    }
}
