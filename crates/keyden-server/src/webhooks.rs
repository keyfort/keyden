//! Webhook delivery + admin API (API.md §4).
//!
//! Events (`approval.requested`, `approval.decided`, `access.denied`,
//! `webhook.test`) are POSTed to subscribed endpoints as
//! `{id, type, created_at, data}` with:
//!   `X-Broker-Signature: t=<unix>,v1=<HMAC-SHA256(secret, "{t}.{body}")>`
//!   `X-Broker-Event-Id: <event id>`   (receiver dedup key)
//!
//! Delivery is fire-and-forget from the request path: `emit` clones
//! subscribers and spawns a task per endpoint that retries with
//! exponential backoff (5 attempts). Final failures are audited.
//!
//! Endpoint URLs are admin-registered; HTTPS is required except for
//! loopback hosts (local dev receivers).

use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use hmac::{Hmac, Mac};
use keyden_core::webhooks::WebhookEndpoint;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ATTEMPTS: u32 = 5;
const ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Backoff schedule between attempts (seconds): 1, 2, 4, 8.
const BACKOFF_SECS: [u64; 4] = [1, 2, 4, 8];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn rfc3339(unix_secs: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_secs as i64)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// HMAC-SHA256 hex of `{timestamp}.{body}` under `secret` — Stripe-style
/// `t=...,v1=...` signature receivers can verify.
pub fn signature_header(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let sig = mac.finalize().into_bytes();
    format!("t={},v1={}", timestamp, hex::encode(sig))
}

/// Validate a webhook URL: http(s) only; plain http allowed solely
/// for loopback (dev receivers). Also enforces the server's egress
/// policy so cloud-metadata or disallowed private IP literals fail fast
/// at registration time rather than only at delivery time.
pub(crate) fn validate_url(
    raw: &str,
    policy: crate::egress::EgressPolicy,
) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid url: {e}"))?;
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "webhook URL missing host".to_string())?;
    match url.scheme() {
        "https" => {}
        "http" => {
            if host != "localhost" && host != "127.0.0.1" && host != "::1" && host != "[::1]" {
                return Err("webhook URLs must be https (http allowed only for loopback)".into());
            }
        }
        other => return Err(format!("unsupported scheme '{other}'")),
    }
    crate::egress::check_host_literal(host, policy)
        .map_err(|reason| format!("webhook host blocked: {reason}"))?;
    Ok(url)
}

/// Fire `event_type` with `data` to every subscribed endpoint.
/// Cheap and non-blocking — safe to call on hot request paths.
pub async fn emit(state: &Arc<AppState>, event_type: &str, data: Value) {
    // Slack approvals are independent of webhook subscribers — fire
    // before the early return so they work with zero webhooks configured.
    if event_type == "approval.requested" {
        crate::slack::notify_approval(state, &data);
    }
    let subscribers = state.webhooks.lock().await.subscribers(event_type);
    if subscribers.is_empty() {
        return;
    }
    let event_id = uuid::Uuid::now_v7().to_string();
    let created_at = rfc3339(unix_now());
    for endpoint in subscribers {
        let state = Arc::clone(state);
        let body = json!({
            "id": event_id,
            "type": event_type,
            "created_at": created_at,
            "data": data,
        });
        tokio::spawn(async move {
            deliver(&state, endpoint, body).await;
        });
    }
}

/// POST one event to one endpoint with retries. Never panics, never
/// logs the body (event data may carry a grant token).
async fn deliver(state: &Arc<AppState>, endpoint: WebhookEndpoint, body: Value) {
    let payload = match serde_json::to_vec(&body) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(webhook = %endpoint.id, "cannot serialize event: {e}");
            return;
        }
    };
    let ts = unix_now();
    let sig = signature_header(&endpoint.secret, ts, &payload);

    let mut last_err = String::new();
    for attempt in 0..MAX_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(
                BACKOFF_SECS[attempt as usize - 1],
            ))
            .await;
        }
        let result = state
            .proxy_client
            .post(&endpoint.url)
            .header("content-type", "application/json")
            .header("x-broker-signature", &sig)
            .header("x-broker-event-id", body["id"].as_str().unwrap_or(""))
            .body(payload.clone())
            .timeout(ATTEMPT_TIMEOUT)
            .send()
            .await;
        match result {
            Ok(resp) if resp.status().is_success() => {
                state
                    .metrics
                    .inc("keyden_webhook_deliveries_total", &[("result", "ok")]);
                tracing::debug!(webhook = %endpoint.id, "delivered");
                return;
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    tracing::warn!(
        webhook = %endpoint.id,
        url = %endpoint.url,
        error = %last_err,
        "webhook delivery failed after {MAX_ATTEMPTS} attempts"
    );
    state
        .metrics
        .inc("keyden_webhook_deliveries_total", &[("result", "failed")]);
    let mut event = keyden_core::audit::AuditEvent::new("webhook.delivery_failed");
    event.extra.insert("webhook_id".into(), endpoint.id.clone());
    event.extra.insert("url".into(), endpoint.url.clone());
    event.extra.insert("error".into(), last_err);
    event.extra.insert(
        "event_type".into(),
        body["type"].as_str().unwrap_or("").to_string(),
    );
    crate::audit::record_audit(state, event).await;
}

// ---------- Admin API ----------

fn endpoint_json(e: &WebhookEndpoint, include_secret: bool) -> Value {
    let mut v = json!({
        "object": "webhook_endpoint",
        "id": e.id,
        "url": e.url,
        "events": e.events,
        "enabled": e.enabled,
        "created_at": rfc3339(e.created_at),
    });
    if include_secret {
        v["secret"] = json!(e.secret);
    }
    v
}

/// GET /admin/v1/webhooks — list registered endpoints (secrets hidden).
pub async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::WebhooksRead,
    )
    .await?;
    let store = state.webhooks.lock().await;
    let data: Vec<Value> = store
        .list()
        .iter()
        .map(|e| endpoint_json(e, false))
        .collect();
    Ok(Json(json!({"object": "list", "data": data})))
}

#[derive(Deserialize)]
pub struct CreateWebhook {
    url: String,
    /// Event names, or ["*"] for all. Empty = all known events.
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

/// POST /admin/v1/webhooks — register an endpoint. Returns the signing
/// secret exactly once; it is required to verify `X-Broker-Signature`.
pub async fn create_webhook(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    Json(body): Json<CreateWebhook>,
) -> Result<axum::response::Response, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::WebhooksWrite,
    )
    .await?;
    let url = validate_url(&body.url, state.config.egress_policy())
        .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;
    let events = if body.events.is_empty() {
        keyden_core::webhooks::KNOWN_EVENTS
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        for ev in &body.events {
            if ev != "*" && !keyden_core::webhooks::KNOWN_EVENTS.contains(&ev.as_str()) {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    format!("unknown event '{ev}'"),
                ));
            }
        }
        body.events
    };
    // whsec_ + 32 random bytes hex — unguessable signing secret.
    let secret = format!("whsec_{}", hex::encode(rand::random::<[u8; 32]>()));
    let endpoint = WebhookEndpoint {
        id: format!("wh_{}", uuid::Uuid::now_v7().simple()),
        url: url.to_string(),
        secret,
        events,
        enabled: body.enabled.unwrap_or(true),
        created_at: unix_now(),
    };
    let id = endpoint.id.clone();
    state
        .webhooks
        .lock()
        .await
        .insert(endpoint.clone())
        .map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                format!("cannot persist webhook: {e}"),
            )
        })?;

    let mut event = keyden_core::audit::AuditEvent::new("webhook.registered");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.extra.insert("webhook_id".into(), id.clone());
    crate::audit::record_audit(&state, event).await;

    // Verification challenge: fire a signed `webhook.test` event so
    // the receiver can confirm delivery + signature before go-live.
    emit(
        &state,
        "webhook.test",
        json!({"webhook_id": id, "message": "keyden webhook verification"}),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "object": "webhook_endpoint",
            "id": id,
            "url": endpoint.url,
            "events": endpoint.events,
            "enabled": endpoint.enabled,
            "secret": endpoint.secret,
            "created_at": rfc3339(endpoint.created_at),
        })),
    )
        .into_response())
}

/// DELETE /admin/v1/webhooks/{id}
pub async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::WebhooksWrite,
    )
    .await?;
    let removed = state.webhooks.lock().await.remove(&id).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("cannot update webhooks: {e}"),
        )
    })?;
    if !removed {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "webhook endpoint not found",
        ));
    }
    Ok(Json(
        json!({"object": "webhook_endpoint", "id": id, "deleted": true}),
    ))
}

/// POST /admin/v1/webhooks/{id}/test — send a signed test event.
pub async fn test_webhook(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::WebhooksWrite,
    )
    .await?;
    {
        let store = state.webhooks.lock().await;
        if store.get(&id).is_none() {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "webhook endpoint not found",
            ));
        }
    }
    emit(
        &state,
        "webhook.test",
        json!({"webhook_id": id, "message": "manual test from admin API"}),
    )
    .await;
    Ok(Json(
        json!({"object": "webhook_test", "webhook_id": id, "queued": true}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::EgressPolicy;

    #[test]
    fn validate_url_blocks_imds_and_enforces_egress_policy() {
        assert!(validate_url("https://hooks.example.com/keyden", EgressPolicy::PublicOnly).is_ok());
        assert!(validate_url("https://169.254.169.254/hook", EgressPolicy::PublicOnly).is_err());
        assert!(validate_url("https://169.254.169.254/hook", EgressPolicy::AllowPrivate).is_err());
        assert!(validate_url(
            "https://[::ffff:169.254.169.254]/hook",
            EgressPolicy::AllowPrivate
        )
        .is_err());
        assert!(validate_url("http://127.0.0.1:9000/hook", EgressPolicy::PublicOnly).is_err());
        assert!(validate_url("http://127.0.0.1:9000/hook", EgressPolicy::AllowPrivate).is_ok());
        assert!(validate_url("http://hooks.example.com/hook", EgressPolicy::AllowPrivate).is_err());
    }
}
