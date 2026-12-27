//! What an approval covers, and what a receipt says about a call.
//!
//! `docs/rfc/0006-approvals-and-receipts.md` is the written form of this
//! module. A change here needs a new version there and new test vectors.

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// First line of the hashed text. Keeps other hashes from being mistaken
/// for a request, and changes with the layout.
const REQUEST_DOMAIN: &str = "keyden-request-v1";
/// The `receipt` claim: which format this is.
pub const RECEIPT_FORMAT: &str = "keyden-action-v1";

/// sha256 of `data` in lowercase hex.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// One request, described so that its hash can be recomputed from a receipt
/// without knowing any value that was sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RequestFacts {
    /// HTTP method that is sent.
    pub method: String,
    /// `scheme://host:port/path` that is called, without the query.
    pub upstream: String,
    /// What policy judged: `POST api.stripe.com/v1/refunds`, or
    /// `MCP mcp.example.com/tools/refund_charge`.
    pub action: String,
    /// Hash of the raw query string. `None` without a query.
    pub query_sha256: Option<String>,
    /// Hash of the raw body.
    pub body_sha256: String,
    /// MCP only: hash of the canonical JSON of `params`. The request hash
    /// uses it instead of the body, whose JSON-RPC id differs in a retry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params_sha256: Option<String>,
    /// MCP only: digest of the tool definition the call relies on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_schema: Option<String>,
    /// Each covered header, with the hash of its value.
    pub headers: BTreeMap<String, String>,
}

impl RequestFacts {
    /// The value an approval is bound to.
    #[must_use]
    pub fn hash(&self) -> String {
        let content = match &self.params_sha256 {
            Some(params) => format!("params:{params}"),
            None => format!("body:{}", self.body_sha256),
        };
        let mut text = [
            REQUEST_DOMAIN,
            &self.method,
            &self.upstream,
            &self.action,
            self.query_sha256.as_deref().unwrap_or("-"),
            &content,
            self.tool_schema.as_deref().unwrap_or("-"),
        ]
        .join("\n");
        for (name, value) in &self.headers {
            text.push_str(&format!("\n{name}:{value}"));
        }
        sha256_hex(text.as_bytes())
    }

    /// Read the `request` claim of a receipt.
    fn from_claim(request: &Value) -> Result<Self, String> {
        let text = |name: &str| {
            request[name]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("request.{name} is missing"))
        };
        let optional = |name: &str| match &request[name] {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s.clone())),
            _ => Err(format!("request.{name} is not text")),
        };
        let headers = request["headers"]
            .as_object()
            .ok_or("request.headers is missing")?
            .iter()
            .map(|(k, v)| match v.as_str() {
                Some(hash) => Ok((k.clone(), hash.to_string())),
                None => Err(format!("request.headers.{k} is not text")),
            })
            .collect::<Result<_, _>>()?;
        let facts = Self {
            method: text("method")?,
            upstream: text("upstream")?,
            action: text("action")?,
            query_sha256: optional("query_sha256")?,
            body_sha256: text("body_sha256")?,
            params_sha256: optional("params_sha256")?,
            tool_schema: optional("tool_schema")?,
            headers,
        };
        // A line break in a field could make two requests hash the same.
        let one_line = |s: &str| !s.contains('\n');
        let single = one_line(&facts.method)
            && one_line(&facts.upstream)
            && one_line(&facts.action)
            && facts
                .headers
                .iter()
                .all(|(k, v)| one_line(k) && one_line(v) && !k.contains(':'));
        if single {
            Ok(facts)
        } else {
            Err("a request field contains a separator".into())
        }
    }
}

/// Check what a signature alone does not: that the format is right, and
/// that `request_hash` belongs to the request the receipt describes.
///
/// # Errors
/// When the format is another one, a field is missing, or the hash differs.
pub fn check_claims(claims: &Value) -> Result<(), String> {
    if claims["receipt"] != RECEIPT_FORMAT {
        return Err(format!("not a {RECEIPT_FORMAT} receipt"));
    }
    let request = &claims["request"];
    let facts = RequestFacts::from_claim(request)?;
    if request["request_hash"] != facts.hash() {
        return Err("request_hash does not match the request in the receipt".into());
    }
    Ok(())
}

/// Parts of a request to compare with a receipt. `None` is not compared.
#[derive(Debug, Default)]
pub struct RequestParts<'a> {
    pub query: Option<&'a str>,
    pub body: Option<&'a [u8]>,
    /// Header names in any letter case, with their values.
    pub headers: &'a [(String, String)],
}

/// Say what in `parts` differs from the receipt. Empty when all of it fits.
#[must_use]
pub fn differences(claims: &Value, parts: &RequestParts<'_>) -> Vec<String> {
    let request = &claims["request"];
    let mut out = Vec::new();
    if let Some(query) = parts.query {
        let query = query.strip_prefix('?').unwrap_or(query);
        let given = (!query.is_empty()).then(|| sha256_hex(query.as_bytes()));
        if request["query_sha256"].as_str() != given.as_deref() {
            out.push("the query is different".to_string());
        }
    }
    if let Some(body) = parts.body {
        if request["body_sha256"].as_str() != Some(sha256_hex(body).as_str()) {
            out.push("the body is different".to_string());
        }
    }
    for (name, value) in parts.headers {
        let name = name.trim().to_ascii_lowercase();
        match request["headers"][&name].as_str() {
            None => out.push(format!("the receipt does not cover the header '{name}'")),
            Some(hash) if hash != sha256_hex(value.trim().as_bytes()) => {
                out.push(format!("the header '{name}' is different"));
            }
            Some(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vectors() -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/rfc/0006-vectors.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Build the facts from what is sent, as the broker does.
    fn facts(sent: &Value) -> RequestFacts {
        let text = |name: &str| sent[name].as_str().unwrap_or_default().to_string();
        RequestFacts {
            method: text("method"),
            upstream: text("upstream"),
            action: text("action"),
            query_sha256: sent["query"].as_str().map(|q| sha256_hex(q.as_bytes())),
            body_sha256: sha256_hex(text("body").as_bytes()),
            params_sha256: sent["mcp"].as_bool().unwrap_or(false).then(|| {
                let body: Value = serde_json::from_str(&text("body")).unwrap();
                sha256_hex(&crate::mcp::canonical_json_bytes(&body["params"]))
            }),
            tool_schema: sent["tool_schema"].as_str().map(str::to_string),
            headers: sent["headers"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, v)| (k.clone(), sha256_hex(v.as_str().unwrap().as_bytes())))
                .collect(),
        }
    }

    #[test]
    fn request_hashes_match_the_published_vectors() {
        let vectors = vectors();
        let requests = vectors["requests"].as_array().unwrap();
        assert!(requests.len() >= 5);
        let mut seen = std::collections::BTreeSet::new();
        for v in requests {
            let hash = facts(&v["sent"]).hash();
            assert_eq!(v["request_hash"], hash.as_str(), "{}", v["name"]);
            assert!(seen.insert(hash), "{} repeats a hash", v["name"]);
        }
    }

    #[test]
    fn the_published_receipt_verifies() {
        let vectors = vectors();
        let receipt = &vectors["receipt"];
        let jws = receipt["jws"].as_str().unwrap();
        let claims = crate::token::verify_receipt_with_jwks(jws, &receipt["jwks"]).unwrap();
        assert_eq!(claims, receipt["claims"]);
    }

    fn claims() -> Value {
        let f = RequestFacts {
            method: "POST".into(),
            upstream: "https://a.test:443/x".into(),
            action: "POST a.test/x".into(),
            query_sha256: Some(sha256_hex(b"q=1")),
            body_sha256: sha256_hex(b"{}"),
            headers: BTreeMap::from([("x-account".into(), sha256_hex(b"one"))]),
            ..RequestFacts::default()
        };
        let mut request = serde_json::to_value(&f).unwrap();
        request["request_hash"] = json!(f.hash());
        json!({ "receipt": RECEIPT_FORMAT, "request": request })
    }

    #[test]
    fn a_receipt_must_agree_with_its_own_hash() {
        assert_eq!(check_claims(&claims()), Ok(()));
        for (field, value) in [
            ("method", json!("GET")),
            ("upstream", json!("https://b.test:443/x")),
            ("action", json!("POST a.test/y")),
            ("query_sha256", Value::Null),
            ("body_sha256", json!(sha256_hex(b"[]"))),
            ("tool_schema", json!("sha256:00")),
            ("headers", json!({})),
            ("headers", Value::Null),
            ("method", Value::Null),
        ] {
            let mut c = claims();
            c["request"][field] = value;
            assert!(check_claims(&c).is_err(), "{field}");
        }
        let mut c = claims();
        c["receipt"] = json!("keyden-action-v0");
        assert!(check_claims(&c).is_err());
    }

    #[test]
    fn differences_names_what_does_not_fit() {
        let c = claims();
        let header = |v: &str| vec![("X-Account".to_string(), v.to_string())];
        let good = header("one");
        let parts = RequestParts {
            query: Some("?q=1"),
            body: Some(b"{}"),
            headers: &good,
        };
        assert!(differences(&c, &parts).is_empty());

        let mut bad = header("two");
        bad.push(("User-Agent".into(), "x".into()));
        let parts = RequestParts {
            query: Some(""),
            body: Some(b"{ }"),
            headers: &bad,
        };
        assert_eq!(differences(&c, &parts).len(), 4);
    }
}
