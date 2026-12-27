//! Emergency access that needs two operators (API.md §10).
//!
//! One operator asks and a different one confirms, each signed in as
//! themself. Requests live in memory, so a restart drops them.

use crate::authz::{perm, Admin, AdminGrant};
use crate::error::ApiError;
use crate::error::{api_error, conflict, forbidden, internal, invalid, not_found};
use crate::state::AppState;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::Json;
use keyden_core::audit::AuditEvent;
use keyden_core::policy;
use keyden_core::policy::Delivery;
use keyden_types::{Operation, Principal, PrincipalType, RequestContext, SecretRef};
use serde::Deserialize;
use serde_json::{json, Value};

use super::store_failed;
use keyden_core::approvals::unix_now;
use std::collections::HashMap;

const DEFAULT_TTL_SECS: u64 = 3600;
const MAX_TTL_SECS: u64 = 4 * 3600;
/// How long the second operator has.
const CONFIRM_WITHIN_SECS: u64 = 15 * 60;
const MAX_PENDING: usize = 32;

#[derive(Deserialize)]
pub struct BreakglassRequest {
    /// Who receives the grant.
    principal_id: String,
    #[serde(default = "default_workload")]
    principal_type: PrincipalType,
    secret_ref: String,
    /// `inject` or `proxy`. Both when absent.
    delivery_mode: Option<String>,
    /// Default 1h, at most 4h.
    ttl_secs: Option<u64>,
    justification: String,
}

fn default_workload() -> PrincipalType {
    PrincipalType::Workload
}

#[derive(Clone)]
struct Pending {
    requested_by: String,
    principal: Principal,
    secret_ref: SecretRef,
    deliveries: Vec<String>,
    ttl_secs: u64,
    justification: String,
    expires_at: u64,
}

impl Pending {
    fn json(&self, id: &str) -> Value {
        json!({
            "object": "breakglass_request",
            "id": id,
            "status": "pending",
            "requested_by": self.requested_by,
            "principal_id": self.principal.id,
            "secret_ref": self.secret_ref.as_full(),
            "delivery_modes": self.deliveries,
            "ttl_secs": self.ttl_secs,
            "justification": self.justification,
            "expires_at": self.expires_at,
        })
    }
}

#[derive(Default)]
pub(crate) struct BreakglassStore(HashMap<String, Pending>);

impl BreakglassStore {
    fn drop_expired(&mut self) {
        let now = unix_now();
        self.0.retain(|_, p| p.expires_at > now);
    }
}

/// `POST /admin/v1/breakglass`: ask for emergency access.
pub async fn request(
    Admin {
        state, ctx, grant, ..
    }: Admin<perm::BreakglassIssue>,
    Json(body): Json<BreakglassRequest>,
) -> Result<Json<Value>, ApiError> {
    named_operator(&ctx, &grant)?;
    if body.justification.trim().is_empty() {
        return Err(invalid(&ctx.request_id, "justification is required"));
    }
    let secret_ref =
        SecretRef::parse(&body.secret_ref).map_err(|e| invalid(&ctx.request_id, e.to_string()))?;
    let deliveries = match body.delivery_mode.as_deref() {
        Some(one @ ("inject" | "proxy")) => vec![one.to_string()],
        Some(other) => {
            return Err(invalid(
                &ctx.request_id,
                format!("unknown delivery_mode '{other}' — expected inject|proxy"),
            ))
        }
        None => vec!["inject".to_string(), "proxy".to_string()],
    };
    let pending = Pending {
        requested_by: ctx.principal.id.clone(),
        principal: Principal {
            id: body.principal_id,
            principal_type: body.principal_type,
            attributes: Default::default(),
        },
        secret_ref,
        deliveries,
        ttl_secs: body.ttl_secs.unwrap_or(DEFAULT_TTL_SECS).min(MAX_TTL_SECS),
        justification: body.justification,
        expires_at: unix_now() + CONFIRM_WITHIN_SECS,
    };
    refuse_if_denied(&state, &ctx, &pending)?;

    let id = uuid::Uuid::now_v7().to_string();
    let shown = pending.json(&id);
    let mut ev = grant.event(&ctx, "breakglass.requested");
    describe(&mut ev, &id, &pending);
    {
        let mut store = state.breakglass.lock().unwrap();
        store.drop_expired();
        if store.0.len() >= MAX_PENDING {
            return Err(conflict(
                &ctx.request_id,
                "too many emergency requests are waiting; confirm one or let it expire",
            ));
        }
        store.0.insert(id, pending);
    }
    crate::audit::record_audit(&state, ev).await;
    crate::notify::emit(&state, "breakglass.requested", shown.clone()).await;
    Ok(Json(shown))
}

/// `GET /admin/v1/breakglass`: requests waiting for a second operator.
pub async fn list(
    Admin { state, .. }: Admin<perm::BreakglassIssue>,
) -> Result<Json<Value>, ApiError> {
    let mut store = state.breakglass.lock().unwrap();
    store.drop_expired();
    let data: Vec<Value> = store.0.iter().map(|(id, p)| p.json(id)).collect();
    Ok(Json(json!({ "object": "list", "data": data })))
}

/// `POST /admin/v1/breakglass/{id}/confirm`: a second operator agrees, and
/// gets the grant to pass on.
pub async fn confirm(
    Admin {
        state, ctx, grant, ..
    }: Admin<perm::BreakglassIssue>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    named_operator(&ctx, &grant)?;
    let pending = {
        let mut store = state.breakglass.lock().unwrap();
        store.drop_expired();
        let pending = store.0.get(&id).ok_or_else(|| {
            not_found(
                &ctx.request_id,
                "no such emergency request; it may have expired",
            )
        })?;
        if pending.requested_by == ctx.principal.id {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "SELF_APPROVAL_DENIED",
                "a different operator has to confirm this",
            ));
        }
        let pending = pending.clone();
        store.0.remove(&id);
        pending
    };
    // Policy may have changed since the request.
    refuse_if_denied(&state, &ctx, &pending)?;

    let secret_ref = pending.secret_ref.as_full();
    let token = state
        .tokens
        .issue_breakglass(
            &pending.principal,
            &secret_ref,
            &pending.deliveries,
            pending.ttl_secs,
        )
        .map_err(|e| internal(&ctx.request_id, e.to_string()))?;

    let mut ev = grant.event(&ctx, "access.breakglass");
    describe(&mut ev, &id, &pending);
    ev.set("confirmed_by", &ctx.principal.id);
    // Emergency access without a record would defeat the point of it.
    if crate::audit::record_audit(&state, ev).await.is_none() {
        return Err(store_failed(&ctx, "the audit log cannot be written"));
    }
    crate::notify::emit(
        &state,
        "access.breakglass",
        json!({
            "id": id,
            "principal_id": pending.principal.id,
            "secret_ref": secret_ref,
            "deliveries": pending.deliveries,
            "ttl_secs": pending.ttl_secs,
            "requested_by": pending.requested_by,
            "confirmed_by": ctx.principal.id,
            "justification": pending.justification,
            "request_id": ctx.request_id,
        }),
    )
    .await;

    Ok(Json(json!({
        "object": "breakglass_grant",
        "grant_token": token,
        "principal_id": pending.principal.id,
        "secret_ref": secret_ref,
        "delivery_modes": pending.deliveries,
        "ttl_secs": pending.ttl_secs,
        "expires_at": unix_now() + pending.ttl_secs,
    })))
}

/// Two people are needed, and a shared admin token does not say which
/// person is using it.
fn named_operator(ctx: &RequestContext, grant: &AdminGrant) -> Result<(), ApiError> {
    if grant.auth_mode == "static_token" {
        return Err(forbidden(
            &ctx.request_id,
            "the shared admin token cannot be used for break-glass; sign in as yourself",
        ));
    }
    Ok(())
}

fn describe(ev: &mut AuditEvent, id: &str, pending: &Pending) {
    ev.set("breakglass_id", id)
        .set("target_principal", &pending.principal.id)
        .set("secret_ref", pending.secret_ref.as_full())
        .set("deliveries", pending.deliveries.join(","))
        .set("ttl_secs", pending.ttl_secs.to_string())
        .set("requested_by", &pending.requested_by)
        .set("justification", &pending.justification);
}

/// Emergency access stands in for an approval. It never overrides a deny.
fn refuse_if_denied(
    state: &AppState,
    ctx: &RequestContext,
    pending: &Pending,
) -> Result<(), ApiError> {
    let policies = state.policies.read().unwrap();
    for delivery in &pending.deliveries {
        let decision = policy::evaluate(
            &policies,
            &pending.principal,
            &pending.secret_ref,
            Operation::Read,
            Delivery::parse(delivery),
            &policy::EvalContext::at(ctx.timestamp, None),
        );
        if decision.kind == policy::DecisionKind::Deny {
            return Err(forbidden(
                &ctx.request_id,
                format!(
                    "policy denies this access outright ({}) — break-glass cannot override deny",
                    decision.reason
                ),
            ));
        }
    }
    Ok(())
}
