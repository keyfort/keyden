//! The stored token set, and reading what providers send back.

use keyden_types::SecretValue;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

/// Refresh this far ahead of `expires_at` so an in-flight request never
/// arrives upstream with a token that dies mid-call.
const EXPIRY_SKEW_SECS: i64 = 60;

/// Token material persisted at the service's `secret_ref` as one JSON
/// string. Never logged, never returned to agents.
#[derive(Debug, Clone, Default)]
pub(super) struct TokenSet {
    pub(super) access_token: Option<String>,
    pub(super) refresh_token: Option<String>,
    pub(super) token_type: Option<String>,
    /// Unix seconds; `None` = non-expiring.
    pub(super) expires_at: Option<i64>,
    pub(super) scope: Option<String>,
    /// Provider refused the last refresh; fail closed until reconnect.
    pub(super) needs_reconnect: bool,
    /// Non-secret account metadata (username, account_id, …).
    pub(super) extra: serde_json::Map<String, Value>,
}

impl TokenSet {
    pub(super) fn parse(value: &SecretValue) -> Result<Self, String> {
        let s = value
            .expose_str()
            .ok_or_else(|| "oauth token set is not valid UTF-8".to_string())?;
        let v: Value = serde_json::from_str(s)
            .map_err(|e| format!("oauth token set is not valid JSON: {e}"))?;
        let obj = v
            .as_object()
            .ok_or_else(|| "oauth token set must be a JSON object".to_string())?;
        let get_str = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let expires_at = obj
            .get("expires_at")
            .and_then(|x| x.as_i64().or_else(|| x.as_str()?.parse().ok()));
        let mut extra = serde_json::Map::new();
        for (k, val) in obj {
            if !matches!(
                k.as_str(),
                "access_token"
                    | "refresh_token"
                    | "token_type"
                    | "expires_at"
                    | "scope"
                    | "needs_reconnect"
            ) {
                extra.insert(k.clone(), val.clone());
            }
        }
        Ok(Self {
            access_token: get_str("access_token"),
            refresh_token: get_str("refresh_token"),
            token_type: get_str("token_type"),
            expires_at,
            scope: get_str("scope"),
            needs_reconnect: obj
                .get("needs_reconnect")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            extra,
        })
    }

    pub(super) fn usable_access_token(&self, now: i64) -> Option<&str> {
        if self.needs_reconnect {
            return None;
        }
        let tok = self.access_token.as_deref()?;
        let expired = self
            .expires_at
            .is_some_and(|exp| exp <= now + EXPIRY_SKEW_SECS);
        (!expired).then_some(tok)
    }

    pub(super) fn to_json(&self) -> Result<String, String> {
        let mut obj = serde_json::Map::new();
        if let Some(t) = &self.access_token {
            obj.insert("access_token".into(), json!(t));
        }
        if let Some(t) = &self.refresh_token {
            obj.insert("refresh_token".into(), json!(t));
        }
        if let Some(t) = &self.token_type {
            obj.insert("token_type".into(), json!(t));
        }
        if let Some(e) = self.expires_at {
            obj.insert("expires_at".into(), json!(e));
        }
        if let Some(s) = &self.scope {
            obj.insert("scope".into(), json!(s));
        }
        if self.needs_reconnect {
            obj.insert("needs_reconnect".into(), json!(true));
        }
        for (k, v) in &self.extra {
            obj.insert(k.clone(), v.clone());
        }
        serde_json::to_string(&Value::Object(obj))
            .map_err(|e| format!("oauth token set encode: {e}"))
    }
}

impl TokenSet {
    /// Parse a token-endpoint response into a TokenSet. `expires_in`
    /// (seconds, number or string) becomes `expires_at`.
    pub(super) fn from_token_response(body: &Value) -> Option<Self> {
        let access_token = body
            .get("access_token")
            .and_then(Value::as_str)
            .or_else(|| {
                body.pointer("/authed_user/access_token")
                    .and_then(Value::as_str)
            })?
            .to_string();
        let expires_in = body
            .get("expires_in")
            .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
        let mut extra = serde_json::Map::new();
        if let Some(account) = body.get("account") {
            if account.is_object() {
                extra.insert("account".into(), account.clone());
            }
        }
        if let Some(label) = extract_account_label(body) {
            extra
                .entry("account")
                .or_insert_with(|| json!({ "login": label }));
        }
        Some(Self {
            access_token: Some(access_token),
            refresh_token: body
                .get("refresh_token")
                .and_then(Value::as_str)
                .or_else(|| {
                    body.pointer("/authed_user/refresh_token")
                        .and_then(Value::as_str)
                })
                .map(str::to_string),
            token_type: body
                .get("token_type")
                .and_then(Value::as_str)
                .map(str::to_string),
            expires_at: expires_in.map(|e| now_secs() + e),
            scope: body
                .get("scope")
                .and_then(Value::as_str)
                .map(str::to_string),
            needs_reconnect: false,
            extra,
        })
    }
}

pub(super) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(super) fn live_token_status(set: &TokenSet, now: i64) -> &'static str {
    if set.access_token.is_none() {
        "not_connected"
    } else if set.needs_reconnect
        || (set.expires_at.is_some_and(|e| e <= now + EXPIRY_SKEW_SECS)
            && set.refresh_token.is_none())
    {
        "needs_reconnect"
    } else {
        "connected"
    }
}

pub(super) fn account_label(set: &TokenSet) -> Option<String> {
    set.extra
        .get("account")
        .and_then(|a| a.get("login").or_else(|| a.get("name")))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            set.extra
                .get("username")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
}

pub(super) fn extract_account_label(body: &Value) -> Option<String> {
    const POINTERS: &[&str] = &[
        "/account/login",
        "/login",
        "/name",
        "/workspace_name",
        "/team/name",
        "/authed_user/id",
        "/bot_id",
    ];
    POINTERS.iter().find_map(|p| {
        body.pointer(p)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// Token endpoints return JSON or `application/x-www-form-urlencoded`.
pub(super) fn parse_token_body(text: &str) -> Value {
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).unwrap_or(Value::Null);
    }
    let mut map = serde_json::Map::new();
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), Value::String(url_decode(v)));
    }
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

pub(super) fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &s[i + 1..i + 3];
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn token_body_is_error(body: &Value) -> bool {
    body.get("ok").and_then(Value::as_bool) == Some(false)
        || body.get("error").and_then(Value::as_str).is_some()
}

/// Permanent grant death, matching OneCLI `token_refusal_is_permanent`
/// for an operator-owned OAuth app. `invalid_grant` (except Google
/// clock skew), GitHub `bad_refresh_token`, and Slack
/// `invalid_refresh_token` / `token_revoked` mean reconnect.
/// `invalid_client` is an operator config problem; reconnecting will
/// not fix it. A bare 401 is treated the same way.
pub(super) fn token_refusal_is_permanent(_status: reqwest::StatusCode, body: &Value) -> bool {
    let error = body.get("error").and_then(Value::as_str);
    let desc = body
        .get("error_description")
        .or_else(|| body.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match error {
        Some("invalid_grant") => !desc.contains("reasonable timeframe"),
        Some("bad_refresh_token" | "invalid_refresh_token" | "token_revoked") => true,
        Some("invalid_client" | "deleted_client" | "disabled_client") => false,
        _ => false,
    }
}

/// Provider error fields are safe to surface (they describe the
/// failure, never echo credentials).
pub(super) fn oauth_error_summary(body: &Value) -> String {
    let err = body.get("error").and_then(Value::as_str).unwrap_or("");
    let desc = body
        .get("error_description")
        .or_else(|| body.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let detail = body.get("detail").and_then(Value::as_str).unwrap_or("");
    [err, desc, detail]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(": ")
}

pub(super) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}
