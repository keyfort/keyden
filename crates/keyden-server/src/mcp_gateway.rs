//! Streamable HTTP MCP gateway runtime adapter (`protocol: mcp`).
//!
//! Bridges the pure Sans-IO protocol engine (`keyden_core::mcp`) with
//! Keyden's shared service-gateway execution kernel (`services.rs`):
//! - Bounded `SessionRegistry` binding `(service, Mcp-Session-Id) → principal.id`
//!   to prevent cross-principal session hijacking on legacy `2025-11-25` MCP servers.
//! - Shared `SchemaPinStore` for TOFU/strict tool-poisoning / rug-pull defense.
//! - Stripe-grade JSON-RPC 2.0 error envelopes preserving caller `id`,
//!   `X-Keyden-Receipt`, `Retry-After`, and structured `error.data`.
//! - Discovery response filtering (`tools/list`, `resources/list`, `prompts/list`)
//!   for both `application/json` and `text/event-stream` (SSE), emitting
//!   `mcp.schema_drift` security audit & webhook events on mutation.

use crate::error::ApiError;
use axum::{
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use keyden_core::{
    audit::AuditEvent,
    json_file,
    mcp::{self, ListKind, McpError, McpErrorCode, McpRequestHeaders, PinMode, SchemaPinStore},
    policy::{self, EvalContext},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// Header carrying an MCP session identifier (`2025-03-26` .. `2025-11-25`).
pub const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
/// SEP-2243 request metadata headers (`2026-07-28`).
pub const MCP_METHOD_HEADER: &str = "mcp-method";
pub const MCP_NAME_HEADER: &str = "mcp-name";
pub const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";

/// Hard response buffer cap for `tools/list` / `resources/list` / `prompts/list`
/// discovery responses that Keyden inspects and filters per item.
pub const MAX_DISCOVERY_RESP_BYTES: usize = 4 * 1024 * 1024;

/// Maximum tracked `(service, session_id)` bindings in memory (OOM cap).
const MAX_SESSIONS: usize = 10_000;
/// Idle TTL for session↔principal bindings.
const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);

/// Optional `mcp:` configuration block inside `ServiceConfig` (`KEYDEN_SERVICES_FILE`).
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServiceConfig {
    /// Tool schema pinning mode: `"tofu"` (default, pin the first-seen
    /// digest per tool), `"strict"` (require explicit SHA-256 pins in
    /// `pinned_tools`), or `"off"`.
    #[serde(default)]
    pub pin_schemas: PinMode,
    /// Optional explicit canonical SHA-256 digests (`"sha256:<64 hex>"`)
    /// keyed by tool name.
    #[serde(default)]
    pub pinned_tools: BTreeMap<String, String>,
}

impl McpServiceConfig {
    /// Validate `pinned_tools` digest syntax at service registry load time.
    pub fn validate(&self, service_name: &str) -> Result<(), String> {
        for (tool, digest) in &self.pinned_tools {
            if tool.trim().is_empty() {
                return Err(format!(
                    "service '{service_name}': mcp.pinned_tools contains an empty tool name"
                ));
            }
            let Some(hex_part) = digest.strip_prefix("sha256:") else {
                return Err(format!(
                    "service '{service_name}': mcp.pinned_tools['{tool}'] must start with 'sha256:'"
                ));
            };
            if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "service '{service_name}': mcp.pinned_tools['{tool}'] must be 'sha256:' followed by 64 hex chars"
                ));
            }
        }
        Ok(())
    }
}

/// Server-wide runtime state for MCP services (stored on `AppState`).
#[derive(Debug)]
pub struct McpRuntimeState {
    path: PathBuf,
    pins: Mutex<SchemaPinStore>,
    pub sessions: Mutex<SessionRegistry>,
}

impl McpRuntimeState {
    pub fn load(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        Ok(Self {
            pins: Mutex::new(json_file::load(&path)?),
            sessions: Default::default(),
            path,
        })
    }

    pub fn read_pins<T>(&self, read: impl FnOnce(&SchemaPinStore) -> T) -> T {
        read(&self.pins.lock().unwrap())
    }

    /// Change the pins and keep the change. If it cannot be written, it
    /// holds until the broker stops.
    pub fn update_pins<T>(&self, change: impl FnOnce(&mut SchemaPinStore) -> T) -> T {
        let mut pins = self.pins.lock().unwrap();
        let before = pins.clone();
        let result = change(&mut pins);
        if *pins != before {
            if let Err(e) = json_file::save(&self.path, &*pins) {
                tracing::error!("cannot write {}: {e}", self.path.display());
            }
        }
        result
    }

    /// Accept whatever definitions these services have now.
    pub fn accept_tools<'a>(&self, services: impl IntoIterator<Item = &'a str>) {
        self.update_pins(|pins| {
            for name in services {
                pins.clear_service(name);
            }
        });
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.lock().unwrap().active_count()
    }

    pub fn total_pinned_tools(&self) -> usize {
        self.read_pins(SchemaPinStore::total_pinned_tools)
    }
}

#[derive(Debug, Clone)]
struct SessionBinding {
    principal_id: String,
    expires_at: SystemTime,
}

/// Bounded map binding `(service_name, session_id) → principal_id`.
///
/// Implements the MCP `2026-07-28` Security Best Practices rule against
/// session hijacking: a session ID created for Principal A can never be
/// replayed by Principal B.
#[derive(Debug, Default)]
pub struct SessionRegistry {
    entries: HashMap<(String, String), SessionBinding>,
}

impl SessionRegistry {
    /// Verify that `session_id` on `service` is NOT owned by a different
    /// principal. If previously unbound, binds it to `principal_id`; if already
    /// owned by `principal_id`, slides the expiry forward.
    pub fn verify_or_bind(
        &mut self,
        service: &str,
        session_id: &str,
        principal_id: &str,
    ) -> Result<(), String> {
        let now = SystemTime::now();
        let key = (service.to_string(), session_id.to_string());
        if let Some(existing) = self.entries.get_mut(&key) {
            if existing.expires_at > now {
                if existing.principal_id != principal_id {
                    return Err(format!(
                        "Mcp-Session-Id is bound to a different principal on service '{service}'"
                    ));
                }
                existing.expires_at = now + SESSION_TTL;
                return Ok(());
            }
            self.entries.remove(&key);
        }
        self.insert_bounded(key, principal_id, now);
        Ok(())
    }

    /// Record an `Mcp-Session-Id` returned by an upstream MCP server.
    pub fn bind_from_upstream(&mut self, service: &str, session_id: &str, principal_id: &str) {
        if mcp::validate_session_id(session_id).is_err() {
            return;
        }
        let now = SystemTime::now();
        let key = (service.to_string(), session_id.to_string());
        self.insert_bounded(key, principal_id, now);
    }

    /// Remove a session binding (e.g. after `DELETE /p/{service}`).
    pub fn remove(&mut self, service: &str, session_id: &str) {
        self.entries
            .remove(&(service.to_string(), session_id.to_string()));
    }

    pub fn active_count(&mut self) -> usize {
        let now = SystemTime::now();
        self.entries.retain(|_, v| v.expires_at > now);
        self.entries.len()
    }

    fn insert_bounded(&mut self, key: (String, String), principal_id: &str, now: SystemTime) {
        if self.entries.len() >= MAX_SESSIONS && !self.entries.contains_key(&key) {
            self.entries.retain(|_, v| v.expires_at > now);
            if self.entries.len() >= MAX_SESSIONS {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }
        self.entries.insert(
            key,
            SessionBinding {
                principal_id: principal_id.to_string(),
                expires_at: now + SESSION_TTL,
            },
        );
    }
}

/// Extract optional SEP-2243 + legacy session headers from an Axum `HeaderMap`.
pub fn extract_mcp_headers(headers: &HeaderMap) -> McpRequestHeaders<'_> {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    McpRequestHeaders {
        mcp_method: get(MCP_METHOD_HEADER),
        mcp_name: get(MCP_NAME_HEADER),
        mcp_protocol_version: get(MCP_PROTOCOL_VERSION_HEADER),
        mcp_session_id: get(MCP_SESSION_ID_HEADER),
    }
}

/// Format a Stripe-grade JSON-RPC 2.0 MCP error response preserving the
/// caller's JSON-RPC `id`, HTTP status, optional `X-Keyden-Receipt`, and
/// optional `Retry-After`.
pub fn mcp_error_response(
    request_id: &str,
    err: McpError,
    receipt: Option<&str>,
    extra_data: Option<Value>,
    retry_after: Option<u64>,
) -> Response {
    let status = match err.code {
        McpErrorCode::InvalidRequest | McpErrorCode::HeaderMismatch => StatusCode::BAD_REQUEST,
        McpErrorCode::PermissionDenied | McpErrorCode::ApprovalRequired => StatusCode::FORBIDDEN,
        McpErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        McpErrorCode::ToolSchemaDrift => StatusCode::BAD_GATEWAY,
    };

    let mut data = json!({
        "type": err.code.error_type(),
        "code": err.code.keyden_code(),
        "request_id": request_id,
    });
    if let Some(obj) = data.as_object_mut() {
        if let Some(r) = receipt {
            obj.insert("receipt".to_string(), json!(r));
        }
        if let Some(secs) = retry_after {
            obj.insert("retry_after".to_string(), json!(secs));
        }
        if let Some(Value::Object(extra)) = extra_data {
            for (k, v) in extra {
                obj.entry(k).or_insert(v);
            }
        }
    }

    let body = json!({
        "jsonrpc": "2.0",
        "id": err.id.unwrap_or(Value::Null),
        "error": {
            "code": err.code.as_i32(),
            "message": err.message,
            "data": data,
        }
    });

    let mut resp = (status, Json(body)).into_response();
    if let Some(r) = receipt {
        if let Ok(hv) = HeaderValue::from_str(r) {
            resp.headers_mut().insert(
                header::HeaderName::from_static(crate::receipt::RECEIPT_HEADER),
                hv,
            );
        }
    }
    if let Some(secs) = retry_after {
        if let Ok(hv) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, hv);
        }
    }
    resp
}

/// Losslessly convert a shared gateway `ApiError` into a Stripe-grade MCP
/// JSON-RPC 2.0 error response while preserving `approval_id`, `receipt`,
/// `Retry-After`, and `request_id`.
pub fn api_error_to_mcp_response(err: ApiError, rpc_id: Option<Value>) -> Response {
    let mcp_code = match err.code {
        "APPROVAL_REQUIRED" => McpErrorCode::ApprovalRequired,
        "RATE_LIMITED" | "ACTION_QUOTA_EXCEEDED" => McpErrorCode::RateLimited,
        "VALIDATION" => McpErrorCode::InvalidRequest,
        _ if err.status == StatusCode::TOO_MANY_REQUESTS => McpErrorCode::RateLimited,
        _ if err.status == StatusCode::BAD_REQUEST => McpErrorCode::InvalidRequest,
        _ => McpErrorCode::PermissionDenied,
    };

    let mut retry_after = None;
    for (k, v) in &err.headers {
        if k == header::RETRY_AFTER {
            retry_after = v.parse::<u64>().ok();
        }
    }

    let details = err.details.map(|d| *d);
    let receipt = details
        .as_ref()
        .and_then(|d| d.get("receipt"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    mcp_error_response(
        &err.request_id,
        McpError::new(mcp_code, err.message, rpc_id),
        receipt.as_deref(),
        details,
        retry_after,
    )
}

/// Filter a scrubbed `tools/list`, `resources/list`, or `prompts/list` response
/// (supporting both `application/json` and `text/event-stream`), recording
/// Prometheus counters and emitting `mcp.schema_drift` security audit + webhook
/// events for any detected tool-poisoning / rug-pull mutations.
pub(crate) async fn filter_discovery_response(
    call: crate::services::call::Call<'_>,
    list_kind: ListKind,
    is_sse: bool,
    scrubbed_body: &[u8],
) -> mcp::FilterReport {
    let (state, ctx, service_name) = (call.state, call.ctx, call.service_name);
    let service_host = call.service.host.as_str();
    let secret_ref = &call.service.secret_ref;
    let mcp_cfg = &call.service.mcp;
    let base_eval = EvalContext::at(ctx.timestamp, ctx.source_ip);

    let report = {
        let policies = state.policies.read().unwrap();
        let mut is_visible = |item_id: &str| -> bool {
            let Ok(action) = list_kind.item_action(service_host, item_id) else {
                return false;
            };
            policy::is_mcp_target_visible(&policies, &ctx.principal, secret_ref, action, &base_eval)
        };
        let filter = if is_sse {
            mcp::filter_list_sse
        } else {
            mcp::filter_list_json
        };
        state.mcp.update_pins(|pins| {
            filter(
                scrubbed_body,
                list_kind,
                service_name,
                mcp_cfg.pin_schemas,
                &mcp_cfg.pinned_tools,
                pins,
                &mut is_visible,
            )
        })
    };

    if report.filtered_policy > 0 {
        state.metrics.add(
            "keyden_mcp_tools_filtered_total",
            report.filtered_policy as u64,
        );
    }

    for drift in &report.drift_events {
        state.metrics.inc("keyden_mcp_schema_drift_total", &[]);
        let mut ev = AuditEvent::by(ctx, "mcp.schema_drift");
        ev.secret_ref = Some(secret_ref.as_full_with_version());
        ev.decision = Some("deny".to_string());
        ev.set("service", service_name.to_string());
        ev.set("mcp_tool", drift.tool_name.clone());
        ev.set("pin_mode", drift.mode.as_str().to_string());
        ev.set("actual_schema_sha256", drift.actual.clone());
        if let Some(exp) = &drift.expected {
            ev.set("expected_schema_sha256", exp.clone());
        }
        crate::audit::record_audit(state, ev).await;
        crate::notify::emit(
            state,
            "mcp.schema_drift",
            json!({
                "service": service_name,
                "tool": drift.tool_name,
                "pin_mode": drift.mode.as_str(),
                "expected_schema_sha256": drift.expected,
                "actual_schema_sha256": drift.actual,
                "principal_id": ctx.principal.id,
            }),
        )
        .await;
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_registry_blocks_cross_principal_hijacking() {
        let mut reg = SessionRegistry::default();
        assert!(reg
            .verify_or_bind("stripe-mcp", "sess_1", "agent:a")
            .is_ok());
        // Same principal reuses session cleanly
        assert!(reg
            .verify_or_bind("stripe-mcp", "sess_1", "agent:a")
            .is_ok());
        // Different principal attempting to hijack sess_1 fails closed!
        assert!(reg
            .verify_or_bind("stripe-mcp", "sess_1", "agent:b")
            .is_err());
        // Different service namespace does not collide
        assert!(reg
            .verify_or_bind("github-mcp", "sess_1", "agent:b")
            .is_ok());
    }

    #[test]
    fn changed_tools_are_blocked_unless_a_service_opts_out() {
        let cfg: McpServiceConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(cfg.pin_schemas, PinMode::Tofu);
        assert_eq!(McpServiceConfig::default().pin_schemas, PinMode::Tofu);
        let cfg: McpServiceConfig = serde_yaml::from_str("pin_schemas: off").unwrap();
        assert_eq!(cfg.pin_schemas, PinMode::Off);
    }

    #[test]
    fn an_accepted_tool_stays_pinned_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("keyden-pins-{}", uuid::Uuid::now_v7()));
        let path = dir.join("pins.json");
        let see = |state: &McpRuntimeState, digest: &str| {
            state.update_pins(|pins| {
                pins.check_and_record("s", "pay", digest, PinMode::Tofu, &BTreeMap::new())
            })
        };
        let changed = |o| matches!(o, mcp::SchemaCheckOutcome::DriftDetected { .. });
        assert!(!changed(see(&McpRuntimeState::load(&path).unwrap(), "v1")));
        assert!(changed(see(&McpRuntimeState::load(&path).unwrap(), "v2")));

        let state = McpRuntimeState::load(&path).unwrap();
        state.accept_tools(["another"]);
        assert!(changed(see(&state, "v2")));
        state.accept_tools(["s"]);
        assert!(!changed(see(&state, "v2")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mcp_service_config_validates_sha256_pin_format() {
        let mut cfg = McpServiceConfig::default();
        cfg.pinned_tools.insert(
            "refund_charge".into(),
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        );
        assert!(cfg.validate("stripe-mcp").is_ok());

        cfg.pinned_tools
            .insert("bad_tool".into(), "md5:notasha256".into());
        assert!(cfg.validate("stripe-mcp").is_err());
    }
}
