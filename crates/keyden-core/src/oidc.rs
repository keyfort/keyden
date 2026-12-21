//! Generic OIDC workload-identity exchange (issue #3).
//!
//! Kubernetes ServiceAccount projected tokens are OIDC JWTs signed by
//! the cluster's issuer (`https://kubernetes.default.svc` or the
//! managed OIDC discovery URL). This module verifies them against a
//! configured issuer's JWKS — the same pattern as the GitHub Actions
//! exchange (`github.rs`) but issuer-agnostic, so any OIDC provider
//! (k8s, SPIRE OIDC, generic corporate IdP) can bootstrap a keyden
//! principal.
//!
//! Configuration is a list of trusted issuers; a token is accepted
//! only if its `iss` matches a configured issuer AND its `aud`
//! contains one of that issuer's configured audiences.

use keyden_types::{Principal, PrincipalType};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize)]
pub struct OidcIssuerConfig {
    /// Exact `iss` claim value, e.g. `https://oidc.eks.us-east-1.amazonaws.com/id/XXX`.
    pub issuer: String,
    /// JWKS endpoint used to verify signatures.
    pub jwks_url: String,
    /// Acceptable `aud` values — the projected token's `aud` must
    /// contain at least one (K8s: the audience you configure on the
    /// ServiceAccount token projection, conventionally `keyden`).
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Optional principal type for non-K8s tokens from this issuer
    /// (`"human" | "workload" | "agent"`, default `"workload"`). Set to
    /// `"human"` for corporate IdPs (Okta, Entra ID, Google Workspace)
    /// used by human operators for `/admin/v1/*` RBAC.
    #[serde(default)]
    pub principal_type: Option<String>,
    /// Optional claim to use instead of `sub` when constructing non-K8s
    /// principal IDs (`oidc:<host>:<value>`), e.g. `"email"`. Falls back
    /// to `sub` if absent or unverified (`email_verified == false`).
    #[serde(default)]
    pub id_claim: Option<String>,
    /// Claim containing group memberships (default `"groups"`).
    /// Encoded as a JSON string array in `principal.attributes["groups"]`
    /// to prevent comma-delimiter injection attacks.
    #[serde(default)]
    pub groups_claim: Option<String>,
    /// Claim containing role memberships (default `"roles"`).
    /// Encoded as a JSON string array in `principal.attributes["roles"]`.
    #[serde(default)]
    pub roles_claim: Option<String>,
    /// Exact claim values that MUST be present in the verified OIDC token
    /// before Keyden will issue a principal token (analogous to Vault/OpenBao
    /// `bound_claims` and Kubernetes `claimValidationRules`), e.g.
    /// `{"hd": "acme.com"}` for Google Workspace or `{"tid": "<tenant-id>"}`
    /// for Microsoft Entra ID.
    #[serde(default)]
    pub required_claims: BTreeMap<String, String>,
    /// By default (matching Teleport & Kubernetes), the `email` claim is
    /// only trusted when `email_verified` is boolean `true` (fail closed).
    /// Set `true` only for internal IdPs that never emit `email_verified`.
    #[serde(default)]
    pub allow_unverified_email: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("invalid oidc token: {0}")]
    Invalid(String),
    #[error("oidc token expired")]
    Expired,
    #[error("oidc token audience mismatch")]
    AudienceMismatch,
    #[error("oidc token issuer '{0}' is not trusted")]
    UntrustedIssuer(String),
    #[error("oidc token missing or mismatched required claim '{0}'")]
    RequiredClaimMismatch(String),
}

/// Extract the `iss` claim without verifying the signature — used only
/// to *select* which configured issuer to verify against. The verified
/// decode below re-checks everything.
pub fn unverified_issuer(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get("iss")?.as_str().map(str::to_string)
}

/// Verify an OIDC JWT against `issuer`'s JWKS document.
pub fn verify_oidc_token(
    token: &str,
    jwks: &Value,
    issuer: &OidcIssuerConfig,
) -> Result<Value, OidcError> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|e| OidcError::Invalid(format!("bad header: {e}")))?;
    // K8s OIDC issuers sign RS256; accept ES256 too for other IdPs.
    if !matches!(
        header.alg,
        jsonwebtoken::Algorithm::RS256 | jsonwebtoken::Algorithm::ES256
    ) {
        return Err(OidcError::Invalid(format!(
            "unsupported alg {:?}",
            header.alg
        )));
    }
    let kid = header
        .kid
        .ok_or_else(|| OidcError::Invalid("missing kid".into()))?;
    let jwk_value = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid.as_str()))
        })
        .ok_or_else(|| OidcError::Invalid(format!("unknown signing key '{kid}'")))?;
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk_value.clone())
        .map_err(|e| OidcError::Invalid(format!("bad jwk: {e}")))?;
    let key = jsonwebtoken::DecodingKey::from_jwk(&jwk)
        .map_err(|e| OidcError::Invalid(format!("bad jwk: {e}")))?;

    let alg = header.alg;
    let mut validation = jsonwebtoken::Validation::new(alg);
    validation.set_issuer(&[issuer.issuer.as_str()]);
    validation.validate_exp = true;
    validation.validate_aud = false; // checked manually for array/string tolerance

    let data = jsonwebtoken::decode::<Value>(token, &key, &validation).map_err(|e| {
        if *e.kind() == jsonwebtoken::errors::ErrorKind::ExpiredSignature {
            OidcError::Expired
        } else {
            OidcError::Invalid(e.to_string())
        }
    })?;
    let claims = data.claims;

    // Audience: K8s projected tokens carry a single-string `aud`, but
    // tolerate arrays. Empty configured audiences = accept any (dev).
    if !issuer.audiences.is_empty() {
        let ok = match claims.get("aud") {
            Some(Value::String(s)) => issuer.audiences.iter().any(|a| a == s),
            Some(Value::Array(items)) => items.iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| issuer.audiences.iter().any(|a| a == s))
            }),
            _ => false,
        };
        if !ok {
            return Err(OidcError::AudienceMismatch);
        }
    }

    // Required / bound claims (e.g. Google Workspace `hd`, Entra `tid`).
    for (claim_key, expected) in &issuer.required_claims {
        let matched = match claims.get(claim_key) {
            Some(Value::String(s)) => s == expected,
            Some(Value::Bool(b)) => b.to_string() == *expected,
            Some(Value::Number(n)) => n.to_string() == *expected,
            Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(expected)),
            _ => false,
        };
        if !matched {
            return Err(OidcError::RequiredClaimMismatch(claim_key.clone()));
        }
    }

    Ok(claims)
}

/// Map verified OIDC claims to a keyden [`Principal`].
///
/// Kubernetes ServiceAccount tokens have
/// `sub = "system:serviceaccount:<ns>:<sa>"` and (on clusters with the
/// `kubernetes.io` claim enabled) a structured `kubernetes.io` object.
/// Those map to `k8s:<ns>/<sa>` principals — the same shape SPIFFE
/// SANs produce, so policies treat both identically. Any other `sub`
/// becomes `oidc:<sub>` with the issuer recorded as an attribute.
pub fn principal_from_oidc_claims(issuer: &OidcIssuerConfig, claims: &Value) -> Principal {
    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut attributes = BTreeMap::new();
    attributes.insert("issuer".to_string(), issuer.issuer.clone());
    if let Some(v) = claims.get("jti").and_then(|v| v.as_str()) {
        attributes.insert("jti".to_string(), v.to_string());
    }

    // kubernetes.io structured claim (BoundServiceAccountTokenVolume /
    // newer clusters): {"namespace": ..., "serviceaccount": ..., "pod": {...}}
    if let Some(k8s) = claims.get("kubernetes.io") {
        for (attr, key) in [
            ("namespace", "namespace"),
            ("service_account", "serviceaccount"),
        ] {
            if let Some(v) = k8s.get(key).and_then(|v| v.as_str()) {
                attributes.insert(attr.to_string(), v.to_string());
            }
        }
        if let Some(pod) = k8s
            .get("pod")
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
        {
            attributes.insert("pod".to_string(), pod.to_string());
        }
    }

    // Fallback: parse `system:serviceaccount:ns:sa` out of `sub`.
    let sa_parts: Vec<&str> = sub.split(':').collect();
    let k8s_identity =
        sa_parts.len() == 4 && sa_parts[0] == "system" && sa_parts[1] == "serviceaccount";
    if k8s_identity {
        attributes
            .entry("namespace".to_string())
            .or_insert_with(|| sa_parts[2].to_string());
        attributes
            .entry("service_account".to_string())
            .or_insert_with(|| sa_parts[3].to_string());
    }

    // Corporate IdP claims:
    // - `email`: fail closed unless `email_verified == true` (or operator
    //   explicitly opted into `allow_unverified_email: true`).
    // - `groups`, `roles`, `amr`: stored as JSON string arrays so a group
    //   name containing `,` can never forge membership in another group.
    // - `acr` and `auth_time`: preserved for RBAC MFA & fresh-login checks.
    let email_trusted = issuer.allow_unverified_email
        || claims.get("email_verified").and_then(|v| v.as_bool()) == Some(true);
    if email_trusted {
        if let Some(email) = claims
            .get("email")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            attributes.insert("email".to_string(), email.to_string());
        }
    }
    let groups_key = issuer.groups_claim.as_deref().unwrap_or("groups");
    if let Some(encoded) = extract_json_list_claim(claims, groups_key) {
        attributes.insert("groups".to_string(), encoded);
    }
    let roles_key = issuer.roles_claim.as_deref().unwrap_or("roles");
    if let Some(encoded) = extract_json_list_claim(claims, roles_key) {
        attributes.insert("roles".to_string(), encoded);
    }
    if let Some(encoded) = extract_json_list_claim(claims, "amr") {
        attributes.insert("amr".to_string(), encoded);
    }
    if let Some(acr) = claims
        .get("acr")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        attributes.insert("acr".to_string(), acr.to_string());
    }
    if let Some(auth_time) = claims.get("auth_time").and_then(|v| v.as_u64()) {
        attributes.insert("auth_time".to_string(), auth_time.to_string());
    }

    let id = if k8s_identity {
        format!("k8s:{}/{}", sa_parts[2], sa_parts[3])
    } else {
        attributes.insert("subject".to_string(), sub.clone());
        let host = issuer
            .issuer
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("oidc");
        let ident = issuer
            .id_claim
            .as_deref()
            .and_then(|claim| {
                if claim == "email" && !email_trusted {
                    return None;
                }
                claims.get(claim).and_then(|v| v.as_str())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or(sub.as_str());
        format!("oidc:{host}:{ident}")
    };

    let principal_type = if k8s_identity {
        PrincipalType::Workload
    } else {
        match issuer.principal_type.as_deref() {
            Some("human") => PrincipalType::Human,
            Some("agent") => PrincipalType::Agent,
            _ => PrincipalType::Workload,
        }
    };

    Principal {
        id,
        principal_type,
        attributes,
    }
}

/// Extract a string or array-of-strings OIDC claim and encode it as a
/// JSON string array (`["a","b"]`) so values containing commas or
/// whitespace cannot forge membership in another group/role.
fn extract_json_list_claim(claims: &Value, key: &str) -> Option<String> {
    let vals: Vec<&str> = match claims.get(key)? {
        Value::String(s) if !s.trim().is_empty() => vec![s.trim()],
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
        _ => return None,
    };
    if vals.is_empty() {
        None
    } else {
        serde_json::to_string(&vals).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    fn b64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn test_key_and_jwks() -> (Value, String) {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::traits::PublicKeyParts;
        use rsa::RsaPrivateKey;
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let pem = priv_key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
        let jwks = json!({
            "keys": [{
                "kty": "RSA",
                "kid": "k8s-key-1",
                "use": "sig",
                "alg": "RS256",
                "n": b64url(&pub_key.n().to_bytes_be()),
                "e": b64url(&pub_key.e().to_bytes_be()),
            }]
        });
        (jwks, pem.to_string())
    }

    fn issuer() -> OidcIssuerConfig {
        OidcIssuerConfig {
            issuer: "https://oidc.example.com".into(),
            jwks_url: "https://oidc.example.com/jwks".into(),
            audiences: vec!["keyden".into()],
            principal_type: None,
            id_claim: None,
            groups_claim: None,
            roles_claim: None,
            required_claims: BTreeMap::new(),
            allow_unverified_email: false,
        }
    }

    fn k8s_claims() -> Value {
        json!({
            "iss": "https://oidc.example.com",
            "aud": "keyden",
            "sub": "system:serviceaccount:prod:checkout-api",
            "kubernetes.io": {
                "namespace": "prod",
                "serviceaccount": "checkout-api",
                "pod": {"name": "checkout-api-7d9f-x2", "uid": "u1"}
            },
            "iat": 1000,
            "exp": 9999999999u64,
            "jti": "tok-1"
        })
    }

    fn sign(claims: &Value, pem: &str) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("k8s-key-1".into());
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, claims, &key).unwrap()
    }

    #[test]
    fn verify_and_map_k8s_principal() {
        let (jwks, pem) = test_key_and_jwks();
        let issuer = issuer();
        let token = sign(&k8s_claims(), &pem);
        assert_eq!(
            unverified_issuer(&token).as_deref(),
            Some("https://oidc.example.com")
        );
        let claims = verify_oidc_token(&token, &jwks, &issuer).unwrap();
        let p = principal_from_oidc_claims(&issuer, &claims);
        assert_eq!(p.id, "k8s:prod/checkout-api");
        assert_eq!(p.attributes["namespace"], "prod");
        assert_eq!(p.attributes["service_account"], "checkout-api");
        assert_eq!(p.attributes["pod"], "checkout-api-7d9f-x2");
    }

    #[test]
    fn sub_fallback_without_kubernetes_io_claim() {
        let issuer = issuer();
        let claims = json!({
            "iss": "https://oidc.example.com",
            "sub": "system:serviceaccount:staging:batch-job",
        });
        let p = principal_from_oidc_claims(&issuer, &claims);
        assert_eq!(p.id, "k8s:staging/batch-job");
        assert_eq!(p.attributes["namespace"], "staging");
    }

    #[test]
    fn non_k8s_sub_gets_oidc_prefix() {
        let issuer = issuer();
        let claims = json!({
            "iss": "https://oidc.example.com",
            "sub": "user:alice@example.com",
        });
        let p = principal_from_oidc_claims(&issuer, &claims);
        assert!(p.id.starts_with("oidc:oidc.example.com:"));
        assert_eq!(p.attributes["subject"], "user:alice@example.com");
    }

    #[test]
    fn corporate_idp_maps_human_email_groups_roles_and_mfa_fail_closed() {
        let issuer = OidcIssuerConfig {
            issuer: "https://acme.okta.com/oauth2/default".into(),
            jwks_url: "https://acme.okta.com/oauth2/default/v1/keys".into(),
            audiences: vec!["keyden".into()],
            principal_type: Some("human".into()),
            id_claim: Some("email".into()),
            groups_claim: None,
            roles_claim: None,
            required_claims: BTreeMap::new(),
            allow_unverified_email: false,
        };
        let claims = json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "sub": "00u123456789",
            "email": "alice@acme.com",
            "email_verified": true,
            "groups": ["engineering", "keyden-secops", "foo,spoofed-group"],
            "roles": ["approver"],
            "amr": ["pwd", "hwk"],
            "acr": "phr",
            "auth_time": 1700000000u64,
        });
        let p = principal_from_oidc_claims(&issuer, &claims);
        assert_eq!(p.id, "oidc:acme.okta.com:alice@acme.com");
        assert_eq!(p.principal_type, PrincipalType::Human);
        assert_eq!(p.attributes["email"], "alice@acme.com");
        assert_eq!(
            p.attributes["groups"],
            r#"["engineering","keyden-secops","foo,spoofed-group"]"#
        );
        assert!(crate::rbac::multi_attr_contains(
            &p.attributes["groups"],
            "keyden-secops"
        ));
        // Comma inside a group name MUST NOT forge membership in "spoofed-group"!
        assert!(!crate::rbac::multi_attr_contains(
            &p.attributes["groups"],
            "spoofed-group"
        ));
        assert!(crate::rbac::multi_attr_contains(
            &p.attributes["roles"],
            "approver"
        ));
        assert_eq!(p.attributes["acr"], "phr");
        assert_eq!(p.attributes["auth_time"], "1700000000");

        // Fail-closed: BOTH omitted `email_verified` AND `email_verified: false`
        // MUST reject email as id_claim and attribute.
        for bad in [
            json!({
                "iss": "https://acme.okta.com/oauth2/default",
                "sub": "00u999",
                "email": "spoof@acme.com",
                "email_verified": false,
            }),
            json!({
                "iss": "https://acme.okta.com/oauth2/default",
                "sub": "00u999",
                "email": "spoof@acme.com",
            }),
        ] {
            let p2 = principal_from_oidc_claims(&issuer, &bad);
            assert_eq!(p2.id, "oidc:acme.okta.com:00u999");
            assert!(!p2.attributes.contains_key("email"));
        }
    }

    #[test]
    fn required_claims_enforces_tenant_pinning() {
        let (jwks, pem) = test_key_and_jwks();
        let mut iss = issuer();
        iss.required_claims.insert("hd".into(), "acme.com".into());

        let mut ok_claims = k8s_claims();
        ok_claims["hd"] = json!("acme.com");
        let ok_tok = sign(&ok_claims, &pem);
        assert!(verify_oidc_token(&ok_tok, &jwks, &iss).is_ok());

        // Missing or wrong tenant claim MUST be rejected at exchange time.
        let missing_tok = sign(&k8s_claims(), &pem);
        assert!(matches!(
            verify_oidc_token(&missing_tok, &jwks, &iss),
            Err(OidcError::RequiredClaimMismatch(k)) if k == "hd"
        ));

        let mut wrong_claims = k8s_claims();
        wrong_claims["hd"] = json!("evil.com");
        let wrong_tok = sign(&wrong_claims, &pem);
        assert!(matches!(
            verify_oidc_token(&wrong_tok, &jwks, &iss),
            Err(OidcError::RequiredClaimMismatch(k)) if k == "hd"
        ));
    }

    #[test]
    fn rejects_wrong_audience_issuer_and_garbage() {
        let (jwks, pem) = test_key_and_jwks();
        let issuer = issuer();
        let token = sign(&k8s_claims(), &pem);

        // Wrong audience.
        let mut bad_aud = k8s_claims();
        bad_aud["aud"] = json!("other");
        let t = sign(&bad_aud, &pem);
        assert!(matches!(
            verify_oidc_token(&t, &jwks, &issuer),
            Err(OidcError::AudienceMismatch)
        ));

        // Wrong issuer — signature valid but iss not configured.
        let mut bad_iss = k8s_claims();
        bad_iss["iss"] = json!("https://evil.example.com");
        let t = sign(&bad_iss, &pem);
        assert!(verify_oidc_token(&t, &jwks, &issuer).is_err());

        // aud as array containing the right value is accepted.
        let mut arr_aud = k8s_claims();
        arr_aud["aud"] = json!(["other", "keyden"]);
        let t = sign(&arr_aud, &pem);
        assert!(verify_oidc_token(&t, &jwks, &issuer).is_ok());

        assert!(verify_oidc_token("not-a-jwt", &jwks, &issuer).is_err());
        assert_eq!(unverified_issuer("not-a-jwt"), None);
        let _ = token;
    }
}
