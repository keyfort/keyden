//! Turning a stored secret into the credential an API expects.

use crate::services::registry::ServiceCredential;
use std::collections::BTreeSet;

/// Hop-by-hop headers never forwarded in either direction (RFC 9110 §7.6.1).
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(crate) struct RenderedCredential {
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) query_param: Option<(String, String)>,
    /// Extra literal needles for response scrubbing — individual
    /// values inside structured `cookie`/`headers` secrets that the
    /// joined rendered header does not cover verbatim.
    pub(crate) extra_needles: Vec<String>,
    /// Raw OAuth access token that was injected, when this credential
    /// is an OAuth token set. Used to refresh once after an upstream 401.
    pub(crate) oauth_access_token: Option<String>,
}

impl RenderedCredential {
    fn simple(headers: Vec<(String, String)>, query_param: Option<(String, String)>) -> Self {
        Self {
            headers,
            query_param,
            extra_needles: Vec::new(),
            oauth_access_token: None,
        }
    }
}

/// Header names an injected credential may never claim: hop-by-hop
/// framing, request-shape headers the broker owns, and Keyden control
/// headers. Used to validate `headers`-type secret entries and
/// service `extra_headers`.
pub(crate) fn is_forbidden_inject_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    HOP_BY_HOP.contains(&n.as_str())
        || matches!(
            n.as_str(),
            "host"
                | "content-length"
                | "accept-encoding"
                | "x-keyden-receipt"
                | "x-keyden-approval-id"
                | "x-admin-token"
        )
        || n.starts_with("x-keyden-")
}

/// Validate an operator- or secret-supplied header name: a valid HTTP
/// field-name token that is not broker-reserved.
pub(crate) fn valid_inject_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && !is_forbidden_inject_name(name)
}

/// RFC 9110 §5.5 field-value: VCHAR / SP / HTAB / obs-text.
/// CR, LF, NUL, and other CTL octets are rejected so injected
/// credentials cannot split or smuggle headers (Envoy/nginx posture).
pub(crate) fn valid_inject_header_value(value: &str) -> bool {
    value.bytes().all(|b| {
        b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || (0x80..=0xff).contains(&b)
    })
}

/// Cookie names are RFC 6265 tokens. They are not HTTP header names,
/// so broker-reserved header names are allowed as cookie names.
fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn reject_duplicate_names(pairs: &[(String, String)], kind: &str) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for (name, _) in pairs {
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!("{kind} credential: duplicate name '{name}'"));
        }
    }
    Ok(())
}

fn parse_name_value_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    kind: &str,
) -> Result<(String, String), String> {
    let name = obj
        .get("name")
        .and_then(|n| n.as_str())
        .ok_or_else(|| format!("{kind} pair missing 'name'"))?
        .to_string();
    let value = obj
        .get("value")
        .and_then(|n| n.as_str())
        .ok_or_else(|| format!("{kind} '{name}' pair missing 'value'"))?
        .to_string();
    Ok((name, value))
}

fn parse_pair_array(
    items: &[serde_json::Value],
    kind: &str,
) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("{kind} pair entries must be objects"))?;
        pairs.push(parse_name_value_object(obj, kind)?);
    }
    Ok(pairs)
}

/// Parse a structured secret into `(header-name, value)` pairs.
/// Accepts a JSON object map `{"X-A":"v"}` or an array of
/// `{"name","value"}` objects (AgentKeys shape). Returns `None` when
/// the secret is not structured JSON.
fn parse_header_pairs(s: &str) -> Result<Option<Vec<(String, String)>>, String> {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return Ok(None);
    }
    let v: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("structured secret is not valid JSON: {e}"))?;
    let mut pairs = Vec::new();
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let value = val
                    .as_str()
                    .ok_or_else(|| format!("header '{k}' value must be a string"))?
                    .to_string();
                pairs.push((k, value));
            }
        }
        serde_json::Value::Array(items) => {
            pairs = parse_pair_array(&items, "header")?;
        }
        _ => return Ok(None),
    }
    if pairs.is_empty() {
        return Err("structured credential secret is empty".to_string());
    }
    for (name, value) in &pairs {
        if !valid_inject_header_name(name) {
            return Err(format!("invalid or reserved header name '{name}'"));
        }
        if !valid_inject_header_value(value) {
            return Err(format!("invalid header value for '{name}'"));
        }
    }
    reject_duplicate_names(&pairs, "headers")?;
    Ok(Some(pairs))
}

/// Cookie secrets follow AgentKeys paste-all plus structured pairs:
/// raw `sid=abc; theme=dark`, `{"name","value"}`, `{"pairs":[...]}`,
/// or a JSON array of `{name,value}`. A JSON object is never treated
/// as a cookie-name map — that would turn `{name,value}` into
/// `Cookie: name=…; value=…`.
fn parse_cookie_pairs(s: &str) -> Result<Option<Vec<(String, String)>>, String> {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return Ok(None);
    }
    let v: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("cookie credential: secret is not valid JSON: {e}"))?;
    let pairs = match v {
        serde_json::Value::Array(items) => parse_pair_array(&items, "cookie")?,
        serde_json::Value::Object(map) => {
            if let Some(pairs) = map.get("pairs") {
                if map.len() != 1 {
                    return Err(
                        "cookie credential: {pairs:[…]} must not include other fields".to_string(),
                    );
                }
                let items = pairs.as_array().ok_or_else(|| {
                    "cookie credential: 'pairs' must be an array of {name,value}".to_string()
                })?;
                parse_pair_array(items, "cookie")?
            } else if map.len() == 2 && map.contains_key("name") && map.contains_key("value") {
                vec![parse_name_value_object(&map, "cookie")?]
            } else {
                return Err(
                    "cookie credential: JSON object must be {name,value} or {pairs:[…]}"
                        .to_string(),
                );
            }
        }
        _ => {
            return Err(
                "cookie credential: structured secret must be a JSON object or array".to_string(),
            )
        }
    };
    if pairs.is_empty() {
        return Err("cookie credential: structured secret is empty".to_string());
    }
    for (name, value) in &pairs {
        if !valid_cookie_name(name) {
            return Err(format!("invalid cookie name '{name}'"));
        }
        if value.contains(';') || !valid_inject_header_value(value) {
            return Err(format!("invalid cookie value for '{name}'"));
        }
    }
    reject_duplicate_names(&pairs, "cookie")?;
    Ok(Some(pairs))
}

fn require_inject_header_value(name: &str, value: &str) -> Result<(), String> {
    if !valid_inject_header_value(value) {
        return Err(format!("invalid header value for '{name}'"));
    }
    Ok(())
}

/// Attach an injected header, failing closed if the name or value is
/// not a legal HTTP field. Never includes the value in the error.
pub(crate) fn try_inject_header(
    req: reqwest::RequestBuilder,
    name: &str,
    value: &str,
) -> Result<reqwest::RequestBuilder, String> {
    let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("invalid injected header name '{name}'"))?;
    let mut header_value = reqwest::header::HeaderValue::from_str(value)
        .map_err(|_| format!("invalid injected header value for '{name}'"))?;
    header_value.set_sensitive(true);
    Ok(req.header(header_name, header_value))
}

/// Render `{secret}` templates against the fetched secret value.
/// The secret string is used verbatim; binary secrets are rejected
/// for header/query credentials (they can't be represented safely).
pub(crate) fn render_credential(
    cred: &ServiceCredential,
    value: &keyden_types::SecretValue,
) -> Result<RenderedCredential, String> {
    let secret_str = || -> Result<String, String> {
        value
            .expose_str()
            .map(str::to_string)
            .ok_or_else(|| "binary secrets cannot be used in proxy credentials".to_string())
    };
    let render = |template: &Option<String>| -> Result<String, String> {
        let t = template.clone().unwrap_or_else(|| "{secret}".to_string());
        let s = secret_str()?;
        if t.contains("{secret}") {
            Ok(t.replace("{secret}", &s))
        } else {
            Ok(s)
        }
    };

    let rendered = match cred {
        ServiceCredential::Header { name, template } => {
            if !valid_inject_header_name(name) {
                return Err(format!("invalid or reserved header name '{name}'"));
            }
            let rendered = render(template)?;
            require_inject_header_value(name, &rendered)?;
            RenderedCredential::simple(vec![(name.clone(), rendered)], None)
        }
        ServiceCredential::Query { name, template } => {
            let rendered = render(template)?;
            if rendered.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("invalid query credential value".to_string());
            }
            RenderedCredential::simple(vec![], Some((name.clone(), rendered)))
        }
        ServiceCredential::Cookie {} => {
            let s = secret_str()?;
            if let Some(pairs) = parse_cookie_pairs(&s)? {
                let joined = pairs
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                require_inject_header_value("cookie", &joined)?;
                let mut extra_needles: Vec<String> = pairs
                    .iter()
                    .map(|(_, v)| v.clone())
                    .filter(|v| !v.is_empty())
                    .collect();
                extra_needles.push(joined.clone());
                RenderedCredential {
                    headers: vec![("cookie".to_string(), joined)],
                    query_param: None,
                    extra_needles,
                    oauth_access_token: None,
                }
            } else {
                // Raw form: AgentKeys paste-all. The whole stored string
                // is the Cookie header value.
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err("cookie credential: secret is empty".to_string());
                }
                require_inject_header_value("cookie", trimmed)?;
                RenderedCredential::simple(vec![("cookie".to_string(), trimmed.to_string())], None)
            }
        }
        ServiceCredential::Headers {} => {
            let s = secret_str()?;
            let pairs = parse_header_pairs(&s)?.ok_or_else(|| {
                "headers credential: secret must be a JSON object or array of {name,value} pairs"
                    .to_string()
            })?;
            let mut extra_needles: Vec<String> = pairs
                .iter()
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
                .collect();
            extra_needles.extend(pairs.iter().map(|(n, v)| format!("{n}: {v}")));
            RenderedCredential {
                headers: pairs,
                query_param: None,
                extra_needles,
                oauth_access_token: None,
            }
        }
        ServiceCredential::OAuth { .. } => {
            return Err("OAuth credentials come from the token broker".to_string())
        }
        ServiceCredential::Basic {} => {
            let s = secret_str()?;
            let v: serde_json::Value = serde_json::from_str(&s)
                .map_err(|_| "basic credential requires a JSON secret".to_string())?;
            let user = v
                .get("username")
                .and_then(|u| u.as_str())
                .ok_or("basic credential: secret JSON missing 'username'")?;
            let pass = v
                .get("password")
                .and_then(|p| p.as_str())
                .ok_or("basic credential: secret JSON missing 'password'")?;
            if user.contains(':') {
                return Err("basic credential: username must not contain ':'".to_string());
            }
            use base64::Engine;
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            let rendered = format!("Basic {encoded}");
            require_inject_header_value("authorization", &rendered)?;
            RenderedCredential::simple(vec![("authorization".to_string(), rendered)], None)
        }
    };
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_cookie_structured_and_raw() {
        // Structured JSON pairs render "; "-joined under Cookie.
        let pairs = keyden_types::SecretValue::new_str(
            r#"[{"name":"sid","value":"abc"},{"name":"theme","value":"dark"}]"#,
        );
        let rendered = render_credential(&ServiceCredential::Cookie {}, &pairs).unwrap();
        assert_eq!(
            rendered.headers,
            vec![("cookie".to_string(), "sid=abc; theme=dark".to_string())]
        );

        // Raw string secret passes through verbatim.
        let raw = keyden_types::SecretValue::new_str("sid=abc; theme=dark");
        let rendered = render_credential(&ServiceCredential::Cookie {}, &raw).unwrap();
        assert_eq!(rendered.headers[0].1, "sid=abc; theme=dark");

        // Documented single-pair object — must not be read as a name map.
        let one = keyden_types::SecretValue::new_str(r#"{"name":"sid","value":"session_secret"}"#);
        let rendered = render_credential(&ServiceCredential::Cookie {}, &one).unwrap();
        assert_eq!(rendered.headers[0].1, "sid=session_secret");

        // Documented multi-cookie wrapper.
        let wrapped = keyden_types::SecretValue::new_str(
            r#"{"pairs":[{"name":"sid","value":"abc"},{"name":"theme","value":"dark"}]}"#,
        );
        let rendered = render_credential(&ServiceCredential::Cookie {}, &wrapped).unwrap();
        assert_eq!(rendered.headers[0].1, "sid=abc; theme=dark");
    }

    #[test]
    fn render_cookie_rejects_ambiguous_object_and_crlf() {
        let map = keyden_types::SecretValue::new_str(r#"{"sid":"abc","theme":"dark"}"#);
        assert!(render_credential(&ServiceCredential::Cookie {}, &map).is_err());

        let crlf = keyden_types::SecretValue::new_str("sid=abc\r\nX-Injected: 1");
        assert!(render_credential(&ServiceCredential::Cookie {}, &crlf).is_err());
    }

    #[test]
    fn render_headers_from_object_and_array() {
        let secret =
            keyden_types::SecretValue::new_str(r#"{"Authorization":"Bearer t","X-Tenant":"acme"}"#);
        let rendered = render_credential(&ServiceCredential::Headers {}, &secret).unwrap();
        let mut pairs: Vec<(&str, &str)> = rendered
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            vec![("Authorization", "Bearer t"), ("X-Tenant", "acme")]
        );

        // Array form.
        let arr = keyden_types::SecretValue::new_str(
            r#"[{"name":"X-A","value":"1"},{"name":"X-B","value":"2"}]"#,
        );
        let rendered = render_credential(&ServiceCredential::Headers {}, &arr).unwrap();
        assert_eq!(rendered.headers.len(), 2);
    }

    #[test]
    fn render_headers_rejects_forbidden_names() {
        let secret = keyden_types::SecretValue::new_str(r#"{"Host":"evil.com"}"#);
        assert!(render_credential(&ServiceCredential::Headers {}, &secret).is_err());
        let secret2 = keyden_types::SecretValue::new_str(r#"{"Content-Length":"9"}"#);
        assert!(render_credential(&ServiceCredential::Headers {}, &secret2).is_err());
    }

    #[test]
    fn render_headers_rejects_crlf_values() {
        let secret =
            keyden_types::SecretValue::new_str("{\"X-Api-Key\":\"abc\\r\\nX-Injected: 1\"}");
        assert!(render_credential(&ServiceCredential::Headers {}, &secret).is_err());
        assert!(!valid_inject_header_value("ok\nno"));
        assert!(valid_inject_header_value("Bearer token_value"));
    }
}
