//! Slack approval channel — chatops approve/deny for pending approvals.
//!
//! Follows the standard Slack app pattern:
//! - `approval.requested` webhook event → `chat.postMessage` with
//!   Block Kit Approve/Deny buttons (`action_id` `keyden:approve` /
//!   `keyden:deny`, `value` = approval id).
//! - Slack POSTs interactions to `POST /slack/interactions` as
//!   `application/x-www-form-urlencoded` with a `payload` JSON field.
//! - Requests are authenticated with the Slack signing secret
//!   (`v0=` HMAC-SHA256 over `v0:{ts}:{body}`, 5-minute replay window).
//! - The clicking Slack user maps to a Keyden principal via
//!   `KEYDEN_SLACK_USER_MAP`
//!   (`{"U123": {"id": "human:alice", "roles": ["finance"]}}`);
//!   unmapped users get `slack:{user_id}` and can only satisfy
//!   approver patterns equal to that id.
//! - Interactions always answer 200 (Slack requirement); decision
//!   errors are reported ephemerally via `response_url`.
//!
//! Env:
//!   KEYDEN_SLACK_SIGNING_SECRET — required to enable the endpoint
//!   KEYDEN_SLACK_BOT_TOKEN       — `xoxb-…` for chat.postMessage
//!   KEYDEN_SLACK_CHANNEL         — channel id (`C…`) or name (`#ops`)
//!   KEYDEN_SLACK_USER_MAP        — optional JSON map above

use crate::approvals_api::decide_approval;
use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use hmac::{Hmac, Mac};
use keyden_types::{Principal, PrincipalType};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Slack rejects interaction responses older than ~5 minutes; we
/// enforce the same window on inbound signatures (replay protection).
const SIGNATURE_MAX_AGE_SECS: u64 = 300;
const SLACK_API: &str = "https://slack.com/api/chat.postMessage";

#[derive(Debug, Clone, Deserialize)]
struct MappedUser {
    id: String,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SlackConfig {
    signing_secret: String,
    bot_token: String,
    channel: String,
    user_map: BTreeMap<String, MappedUser>,
}

impl SlackConfig {
    pub(crate) fn from_env() -> Self {
        let user_map = std::env::var("KEYDEN_SLACK_USER_MAP")
            .ok()
            .and_then(|s| match serde_json::from_str(&s) {
                Ok(m) => Some(m),
                Err(e) => {
                    tracing::warn!("ignoring invalid KEYDEN_SLACK_USER_MAP JSON: {e}");
                    None
                }
            })
            .unwrap_or_default();
        Self {
            signing_secret: std::env::var("KEYDEN_SLACK_SIGNING_SECRET").unwrap_or_default(),
            bot_token: std::env::var("KEYDEN_SLACK_BOT_TOKEN").unwrap_or_default(),
            channel: std::env::var("KEYDEN_SLACK_CHANNEL").unwrap_or_default(),
            user_map,
        }
    }

    /// Endpoint enabled when the signing secret is configured.
    fn enabled(&self) -> bool {
        !self.signing_secret.is_empty()
    }

    /// Outbound notifications enabled when bot token + channel exist.
    fn can_notify(&self) -> bool {
        self.enabled() && !self.bot_token.is_empty() && !self.channel.is_empty()
    }
}

/// Defense-in-depth validation on Slack's `response_url`: must be
/// `https://hooks.slack.com/...` (or a `*.slack.com` HTTPS endpoint),
/// preventing any crafted payload from turning interaction callbacks
/// into an outbound request to an arbitrary host.
fn is_valid_slack_response_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    host.eq_ignore_ascii_case("hooks.slack.com")
        || host.to_ascii_lowercase().ends_with(".slack.com")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Slack request signature: `v0=` + hex HMAC-SHA256 of
/// `v0:{timestamp}:{raw_body}` under the signing secret.
fn verify_signature(secret: &str, timestamp: &str, body: &[u8], signature: &str) -> bool {
    let Ok(ts) = timestamp.parse::<u64>() else {
        return false;
    };
    if unix_now().abs_diff(ts) > SIGNATURE_MAX_AGE_SECS {
        return false;
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(b"v0:");
    mac.update(timestamp.as_bytes());
    mac.update(b":");
    mac.update(body);
    let expected = format!("v0={}", hex::encode(mac.finalize().into_bytes()));
    // Constant-time compare.
    expected.len() == signature.len()
        && expected
            .bytes()
            .zip(signature.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Minimal `application/x-www-form-urlencoded` decode — we only need
/// the `payload` field, so avoid pulling in a form crate.
fn form_value(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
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
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => out.push(b),
                    Err(_) => out.extend_from_slice(&bytes[i..i + 3]),
                }
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- Outbound: approval.requested → Block Kit message ----------

/// Fire-and-forget: post an approve/deny card to the configured
/// channel. Called from `webhooks::emit` for `approval.requested`
/// events; silently no-ops when Slack isn't configured.
pub fn notify_approval(state: &Arc<AppState>, data: &Value) {
    let cfg = &state.config.slack;
    if !cfg.can_notify() {
        return;
    }
    let approval_id = data["approval_id"].as_str().unwrap_or("").to_string();
    if approval_id.is_empty() {
        return;
    }
    let bot_token = cfg.bot_token.clone();
    let channel = cfg.channel.clone();
    let client = state.proxy_client.clone();
    // Extract owned fields — the spawned task outlives `data`.
    // `bound_request` is only present for exact_request approvals;
    // secret-scoped approvals fall back to the justification text.
    let fields: Vec<String> = [
        "secret_ref",
        "service",
        "justification",
        "expires_at",
        "requester.id",
        "bound_request.method",
        "bound_request.path",
    ]
    .iter()
    .map(|k| {
        let mut cur = data;
        for part in k.split('.') {
            cur = &cur[part];
        }
        cur.as_str().unwrap_or("").to_string()
    })
    .collect();
    tokio::spawn(async move {
        let [secret_ref, service, justification, expires_at, requester, method, path] =
            fields.try_into().unwrap_or_default();
        // Non-bound approvals have no bound_request — show the
        // justification as the request line instead of empty method/path.
        let request_line = if method.is_empty() {
            justification.clone()
        } else {
            format!("`{} {}`", method, path)
        };
        let text = format!("Approval required: {} — {}", request_line, secret_ref);
        let service_line = if service.is_empty() {
            String::new()
        } else {
            format!("\n*Service:* `{service}`")
        };
        let blocks = json!([
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(
                        "*Approval required*\n*Request:* {}\n*Secret:* `{}`{}\n*Requester:* `{}`\n*Expires:* {}",
                        request_line,
                        secret_ref,
                        service_line,
                        requester,
                        expires_at,
                    )
                }
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "action_id": "keyden:approve",
                        "style": "primary",
                        "value": approval_id,
                        "text": { "type": "plain_text", "text": "Approve" }
                    },
                    {
                        "type": "button",
                        "action_id": "keyden:deny",
                        "style": "danger",
                        "value": approval_id,
                        "text": { "type": "plain_text", "text": "Deny" }
                    }
                ]
            }
        ]);
        let resp = client
            .post(SLACK_API)
            .bearer_auth(&bot_token)
            .json(&json!({
                "channel": channel,
                "text": text,
                "blocks": blocks,
            }))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => {
                if let Ok(v) = r.json::<Value>().await {
                    if v["ok"].as_bool() != Some(true) {
                        tracing::warn!("slack chat.postMessage failed: {}", v["error"]);
                    }
                }
            }
            Ok(r) => tracing::warn!(status = %r.status(), "slack chat.postMessage http error"),
            Err(e) => tracing::warn!("slack chat.postMessage failed: {e}"),
        }
    });
}

// ---------- Inbound: POST /slack/interactions ----------

#[derive(Debug, Deserialize)]
struct SlackPayload {
    #[serde(rename = "type")]
    kind: String,
    user: SlackUser,
    actions: Option<Vec<SlackAction>>,
    #[serde(rename = "response_url")]
    response_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SlackUser {
    id: String,
    #[serde(default)]
    username: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SlackAction {
    action_id: String,
    value: Option<String>,
}

fn slack_principal(cfg: &SlackConfig, slack_id: &str) -> Principal {
    if let Some(m) = cfg.user_map.get(slack_id) {
        let mut attributes = BTreeMap::new();
        if !m.roles.is_empty() {
            attributes.insert("roles".to_string(), m.roles.join(","));
        }
        return Principal {
            id: m.id.clone(),
            principal_type: PrincipalType::Human,
            attributes,
        };
    }
    Principal {
        id: format!("slack:{slack_id}"),
        principal_type: PrincipalType::Human,
        attributes: BTreeMap::new(),
    }
}

/// `POST /slack/interactions` — Slack-signed approve/deny clicks.
/// Always responds 200 (Slack retries on non-2xx); decision errors are
/// reported back through `response_url` as ephemeral text.
pub async fn handle_interactions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let cfg = &state.config.slack;
    if !cfg.enabled() {
        return Err(api_error(
            "slack-not-configured",
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "slack approvals are not configured",
        ));
    }

    let signature = headers
        .get("x-slack-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let timestamp = headers
        .get("x-slack-request-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !verify_signature(&cfg.signing_secret, timestamp, &body, signature) {
        return Err(api_error(
            "slack-interactions",
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "invalid slack signature",
        ));
    }

    let body_str = String::from_utf8_lossy(&body);
    let payload_str = form_value(&body_str, "payload").ok_or_else(|| {
        api_error(
            "slack-interactions",
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "missing payload field",
        )
    })?;
    let payload: SlackPayload = serde_json::from_str(&payload_str).map_err(|e| {
        api_error(
            "slack-interactions",
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("invalid slack payload: {e}"),
        )
    })?;

    if payload.kind != "block_actions" {
        return Ok(Json(json!({ "ok": true })));
    }
    let Some(action) = payload.actions.as_ref().and_then(|a| a.first()) else {
        return Ok(Json(json!({ "ok": true })));
    };
    let approve = match action.action_id.as_str() {
        "keyden:approve" => true,
        "keyden:deny" => false,
        _ => return Ok(Json(json!({ "ok": true }))),
    };
    let Some(approval_id) = action.value.clone() else {
        return Ok(Json(json!({ "ok": true })));
    };

    let principal = slack_principal(cfg, &payload.user.id);
    let ctx = keyden_types::RequestContext {
        request_id: format!("slack-{}", uuid::Uuid::now_v7()),
        principal,
        source_ip: None,
        timestamp: SystemTime::now(),
    };
    let decision_str = if approve { "approved" } else { "denied" };
    let note = Some(format!(
        "via Slack by {}",
        payload.user.username.as_deref().unwrap_or(&payload.user.id)
    ));

    let result = decide_approval(
        &state,
        &ctx,
        approval_id.clone(),
        approve,
        decision_str,
        note,
    )
    .await;

    // Best-effort: update the original card via response_url (strictly
    // validated to Slack's HTTPS hooks domain).
    // Only replace the original card once the approval reaches a terminal
    // state — errors are returned ephemerally and partial M-of-N votes
    // leave the Approve/Deny buttons intact for remaining approvers.
    if let Some(url) = payload.response_url {
        if is_valid_slack_response_url(&url) {
            let reply_body = slack_callback_payload(&approval_id, decision_str, &result);
            let state2 = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = state2
                    .proxy_client
                    .post(&url)
                    .json(&reply_body)
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await;
            });
        } else {
            tracing::warn!(url = %url, "ignoring non-Slack response_url in interaction payload");
        }
    }

    // Slack requires 200 even on decision errors (else it retries and
    // the approver sees "dispatch_failed").
    Ok(Json(json!({ "ok": true })))
}

/// Build the Slack `response_url` callback payload for an approval click.
///
/// - **Decision error** (unauthorized user, self-approval, expired):
///   reply ephemerally with `replace_original: false` so the interactive
///   card stays intact for real approvers.
/// - **Partial M-of-N quorum** (`status == "pending"`): post an
///   in-channel progress note with `replace_original: false` so
///   remaining approvers still have the Approve/Deny buttons.
/// - **Terminal decision** (`approved` / `denied`): replace the original
///   card so the buttons disappear once finalized.
fn slack_callback_payload(
    approval_id: &str,
    decision_str: &str,
    result: &Result<Json<Value>, ApiError>,
) -> Value {
    match result {
        Ok(Json(v)) if v.get("status").and_then(|s| s.as_str()) == Some("pending") => json!({
            "replace_original": false,
            "response_type": "in_channel",
            "text": format!(
                "✅ Vote ({decision_str}) recorded for `{approval_id}` — awaiting remaining quorum."
            ),
        }),
        Ok(Json(v)) => {
            let final_status = v
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or(decision_str);
            json!({
                "replace_original": true,
                "text": format!("✅ Approval {final_status} for `{approval_id}`"),
            })
        }
        Err(e) => json!({
            "replace_original": false,
            "response_type": "ephemeral",
            "text": format!(
                "⚠️ Could not record decision for `{approval_id}`: {}",
                e.message
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, ts: &str, body: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(b"v0:");
        mac.update(ts.as_bytes());
        mac.update(b":");
        mac.update(body);
        format!("v0={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn signature_verification() {
        let secret = "8f742231b10e8888abcd99yyyzzz85a6";
        let ts = unix_now().to_string();
        let body = b"payload=%7B%22type%22%3A%22block_actions%22%7D";
        let sig = sign(secret, &ts, body);
        assert!(verify_signature(secret, &ts, body, &sig));
        // Wrong secret / tampered body / stale timestamp all fail.
        assert!(!verify_signature("wrong", &ts, body, &sig));
        assert!(!verify_signature(secret, &ts, b"payload=evil", &sig));
        let stale = (unix_now() - SIGNATURE_MAX_AGE_SECS - 10).to_string();
        let stale_sig = sign(secret, &stale, body);
        assert!(!verify_signature(secret, &stale, body, &stale_sig));
    }

    #[test]
    fn form_payload_extraction() {
        let body = "payload=%7B%22type%22%3A%22block_actions%22%2C%22user%22%3A%7B%22id%22%3A%22U1%22%7D%7D&other=x";
        let v = form_value(body, "payload").unwrap();
        assert!(v.contains("block_actions"));
        assert_eq!(form_value(body, "missing"), None);
        // '+' decodes to space per form-urlencoding.
        assert_eq!(percent_decode("a+b%20c"), "a b c");
    }

    #[test]
    fn slack_user_mapping() {
        let mut cfg = SlackConfig::default();
        cfg.user_map.insert(
            "U123".into(),
            MappedUser {
                id: "human:alice".into(),
                roles: vec!["finance".into()],
            },
        );
        let p = slack_principal(&cfg, "U123");
        assert_eq!(p.id, "human:alice");
        assert_eq!(p.attributes["roles"], "finance");
        let unmapped = slack_principal(&cfg, "U999");
        assert_eq!(unmapped.id, "slack:U999");
    }

    #[test]
    fn response_url_validation_rejects_non_slack_hosts() {
        assert!(is_valid_slack_response_url(
            "https://hooks.slack.com/actions/T000/123/abc"
        ));
        assert!(!is_valid_slack_response_url(
            "http://hooks.slack.com/actions/T000/123/abc"
        ));
        assert!(!is_valid_slack_response_url(
            "https://hooks.slack.com.evil.example/actions"
        ));
        assert!(!is_valid_slack_response_url(
            "https://169.254.169.254/latest/meta-data"
        ));
    }

    #[test]
    fn callback_payload_preserves_buttons_on_error_and_partial_quorum() {
        // Decision error must be ephemeral and MUST NOT destroy the card.
        let err: Result<Json<Value>, ApiError> = Err(api_error(
            "req-1",
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "not an approver",
        ));
        let p_err = slack_callback_payload("apr_1", "approved", &err);
        assert_eq!(p_err["replace_original"], false);
        assert_eq!(p_err["response_type"], "ephemeral");

        // Partial M-of-N quorum must keep buttons alive for remaining approvers.
        let partial: Result<Json<Value>, ApiError> =
            Ok(Json(json!({ "id": "apr_1", "status": "pending" })));
        let p_partial = slack_callback_payload("apr_1", "approved", &partial);
        assert_eq!(p_partial["replace_original"], false);
        assert_eq!(p_partial["response_type"], "in_channel");

        // Terminal decision replaces the card to remove stale buttons.
        let done: Result<Json<Value>, ApiError> =
            Ok(Json(json!({ "id": "apr_1", "status": "approved" })));
        let p_done = slack_callback_payload("apr_1", "approved", &done);
        assert_eq!(p_done["replace_original"], true);
    }
}
