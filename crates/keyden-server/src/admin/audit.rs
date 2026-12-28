//! Reading and verifying the audit log.

use crate::authz::{perm, Admin};
use crate::error::invalid;
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::Query;
use axum::Json;
use keyden_core::audit::{AuditEvent, OUTCOME};
use keyden_core::audit_log;
use keyden_core::policy;
use keyden_core::session::is_or_belongs_to;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct AuditQuery {
    /// Exact event name, e.g. `access.deny`.
    event: Option<String>,
    /// Event names to leave out, separated by commas.
    exclude_event: Option<String>,
    principal_id: Option<String>,
    /// Exact `extra.session_id` match.
    session_id: Option<String>,
    decision: Option<String>,
    /// How a call ended: `answered`, `not_sent`, or `unknown`. `open` finds
    /// calls that have not ended yet.
    outcome: Option<String>,
    /// Substring match against the event's secret_ref path.
    secret_ref: Option<String>,
    /// RFC3339 timestamp or relative duration (`30m`, `1h`, `7d`).
    since: Option<String>,
    /// Page size (default 100, max 1000).
    limit: Option<usize>,
    /// Cursor from a previous page's `next_cursor` (a chain hash).
    starting_after: Option<String>,
}

/// GET /admin/v1/audit — filterable audit query, newest first. The cursor
/// leads to older events.
/// The log is re-read per request; fine at broker scale, and always
/// consistent with the on-disk chain.
pub async fn list_audit(
    Admin { state, ctx, .. }: Admin<perm::AuditRead>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let since_unix = match q.since.as_deref() {
        Some(s) => Some(
            parse_since(s)
                .map_err(|e| invalid(&ctx.request_id, format!("invalid 'since': {e}")))?,
        ),
        None => None,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);

    let open: std::collections::HashSet<String> = match q.outcome.as_deref() {
        Some("open") => audit_log::open_calls(&state.config.audit_log)
            .map_err(|e| crate::error::internal(&ctx.request_id, e.to_string()))?
            .into_iter()
            .filter_map(|ev| ev.hash)
            .collect(),
        Some("answered" | "not_sent" | "unknown") | None => Default::default(),
        Some(other) => {
            return Err(invalid(
                &ctx.request_id,
                format!("invalid 'outcome': '{other}' (want answered, not_sent, unknown, or open)"),
            ))
        }
    };

    let text = read_log(&state, &ctx.request_id)?;
    let mut unreadable = 0u64;
    // Newest first: the file is in order of time, and people look for what
    // just happened.
    let events: Vec<AuditEvent> = text
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let event = serde_json::from_str(l).ok();
            unreadable += u64::from(event.is_none());
            event
        })
        .filter(|ev: &AuditEvent| {
            q.event.as_deref().is_none_or(|e| ev.event == e)
                && !q
                    .exclude_event
                    .as_deref()
                    .is_some_and(|names| names.split(',').any(|n| n == ev.event))
                && q.principal_id.as_deref().is_none_or(|p| {
                    ev.principal_id
                        .as_deref()
                        .is_some_and(|id| is_or_belongs_to(id, p))
                })
                && q.session_id
                    .as_deref()
                    .is_none_or(|sid| ev.extra.get("session_id").map(String::as_str) == Some(sid))
                && q.decision
                    .as_deref()
                    .is_none_or(|d| decision_of(ev) == Some(d))
                && match q.outcome.as_deref() {
                    None => true,
                    Some("open") => ev.hash.as_ref().is_some_and(|h| open.contains(h)),
                    Some(want) => ev.extra.get(OUTCOME).map(String::as_str) == Some(want),
                }
                && q.secret_ref
                    .as_deref()
                    .is_none_or(|s| secret_ref_of(ev).is_some_and(|r| r.contains(s)))
                && since_unix.is_none_or(|since| event_unix(ev).is_some_and(|t| t >= since))
        })
        .collect();
    // Cursor: position of `starting_after` hash in the filtered list.
    let start = match &q.starting_after {
        Some(cursor) => {
            let pos = events
                .iter()
                .position(|ev| ev.hash.as_deref() == Some(cursor.as_str()))
                .ok_or_else(|| invalid(&ctx.request_id, "unknown starting_after cursor"))?;
            pos + 1
        }
        None => 0,
    };
    let page: Vec<AuditEvent> = events.into_iter().skip(start).take(limit + 1).collect();
    let has_more = page.len() > limit;
    let page: Vec<AuditEvent> = page.into_iter().take(limit).collect();
    let next_cursor = if has_more {
        page.last().and_then(|ev| ev.hash.clone())
    } else {
        None
    };

    let data: Vec<Value> = page
        .into_iter()
        .map(|ev| {
            let mut v = serde_json::to_value(&ev).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("object".into(), json!("audit_event"));
            }
            v
        })
        .collect();

    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "unreadable_entries": unreadable,
    })))
}

/// The whole log. An empty answer must mean that nothing happened, so a log
/// that cannot be read is an error.
fn read_log(state: &AppState, request_id: &str) -> Result<String, ApiError> {
    match std::fs::read(&state.config.audit_log) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => {
            tracing::error!("the audit log cannot be read: {e}");
            Err(crate::error::internal(
                request_id,
                "the audit log cannot be read",
            ))
        }
    }
}

/// GET /admin/v1/agents — principals observed in the audit log.
/// There is no enrollment registry in v1: identities are
/// cert/GitHub-derived, so "registered" means "seen by the broker".
/// Cursor-paginated by principal id; `starting_after` is the last id
/// of the previous page.
pub async fn list_agents(
    Admin { state, ctx, .. }: Admin<perm::AuditRead>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);

    #[derive(Default)]
    struct Seen {
        principal_type: Option<String>,
        first_seen: Option<String>,
        last_seen: Option<String>,
        requests: u64,
    }
    let text = read_log(&state, &ctx.request_id)?;
    let mut agents: std::collections::BTreeMap<String, Seen> = Default::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(ev) = serde_json::from_str::<AuditEvent>(line) else {
            continue;
        };
        let Some(id) = ev.principal_id else { continue };
        let s = agents.entry(id).or_default();
        if s.principal_type.is_none() {
            s.principal_type = ev.principal_type.clone();
        }
        if s.first_seen.is_none() || ev.ts < *s.first_seen.as_ref().unwrap() {
            s.first_seen = Some(ev.ts.clone());
        }
        if s.last_seen.is_none() || ev.ts > *s.last_seen.as_ref().unwrap() {
            s.last_seen = Some(ev.ts.clone());
        }
        s.requests += 1;
    }

    let disabled_set = state.disabled.lock().await;
    for disabled_id in disabled_set.list() {
        agents.entry(disabled_id).or_default();
    }

    let mut ids: Vec<String> = agents.keys().cloned().collect();
    if let Some(after) = &q.starting_after {
        ids.retain(|id| id > after);
    }
    let has_more = ids.len() > limit;
    let page: Vec<String> = ids.into_iter().take(limit).collect();
    let next_cursor = if has_more { page.last().cloned() } else { None };

    let data: Vec<Value> = page
        .iter()
        .map(|id| {
            let s = &agents[id];
            json!({
                "object": "agent",
                "id": id,
                "type": s.principal_type,
                "first_seen": s.first_seen,
                "last_seen": s.last_seen,
                "requests": s.requests,
                "disabled": disabled_set.contains(id),
            })
        })
        .collect();

    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "next_cursor": next_cursor,
    })))
}

/// GET /admin/v1/audit/verify — hash-chain integrity check.
pub async fn verify_audit(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        ..
    }: Admin<perm::AuditRead>,
) -> Result<Json<Value>, ApiError> {
    match audit_log::verify_file(&state.config.audit_log) {
        Ok(n) => {
            let mut ev = admin_grant.event(&ctx, "audit.verified");
            ev.set("events", n.to_string());
            crate::audit::record_audit(&state, ev).await;
            Ok(Json(json!({
                "object": "audit_verification",
                "valid": true,
                "events": n,
            })))
        }
        Err(e) => Ok(Json(json!({
            "object": "audit_verification",
            "valid": false,
            "error": e.to_string(),
        }))),
    }
}

/// Parse `since`: RFC3339 timestamp or relative duration spec.
fn parse_since(s: &str) -> Result<u64, String> {
    if let Ok(dt) = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
        let unix = dt.unix_timestamp();
        if unix < 0 {
            return Err("timestamp before epoch".into());
        }
        return Ok(unix as u64);
    }
    if let Some(secs) = policy::parse_duration_secs(s) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        return Ok(now.saturating_sub(secs));
    }
    Err(format!(
        "expected RFC3339 timestamp or duration like '1h', got '{s}'"
    ))
}

/// What policy decided. Keyden 0.1.0 kept this in `extra` for calls it
/// refused or held, and a chained log cannot be rewritten.
fn decision_of(ev: &AuditEvent) -> Option<&str> {
    if ev.decision.is_some() {
        return ev.decision.as_deref();
    }
    // Other events use the same name for something else: a vote, or a dry run.
    if !(ev.event.starts_with("secret.") || ev.event == "access.denied") {
        return None;
    }
    match ev.extra.get("decision")?.as_str() {
        "Allow" => Some("allow"),
        "Deny" => Some("deny"),
        "RequireApproval" => Some("require_approval"),
        _ => None,
    }
}

/// The secret an event is about, wherever the event keeps it.
fn secret_ref_of(ev: &AuditEvent) -> Option<&str> {
    ev.secret_ref
        .as_deref()
        .or_else(|| ev.extra.get("secret_ref").map(String::as_str))
}

fn event_unix(ev: &AuditEvent) -> Option<u64> {
    time::OffsetDateTime::parse(&ev.ts, &time::format_description::well_known::Rfc3339)
        .ok()
        .and_then(|dt| u64::try_from(dt.unix_timestamp()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_from_0_1_0_are_still_found() {
        let mut ev = AuditEvent::new("secret.proxy.denied");
        ev.set("decision", "Deny")
            .set("secret_ref", "keychain/stripe");
        assert_eq!(decision_of(&ev), Some("deny"));
        assert_eq!(secret_ref_of(&ev), Some("keychain/stripe"));

        ev.set("decision", "RequireApproval");
        assert_eq!(decision_of(&ev), Some("require_approval"));
    }

    #[test]
    fn a_dry_run_is_not_a_denied_call() {
        let mut ev = AuditEvent::new("policy.explain");
        ev.set("decision", "Deny");
        assert_eq!(decision_of(&ev), None);
    }
}
