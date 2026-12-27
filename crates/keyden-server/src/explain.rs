//! `POST /admin/v1/explain`: dry-run policy evaluation.

use crate::audit::record_audit;
use crate::authz::{perm, Admin};
use crate::error::{invalid, ApiError};
use axum::Json;
use keyden_core::{
    audit::AuditEvent,
    policy,
    policy::{Delivery, EvalContext},
};
use keyden_types::{Operation, Principal, PrincipalType, SecretRef};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Deserialize)]
pub(crate) struct ExplainRequest {
    pub(crate) principal_id: String,
    #[serde(default = "default_workload")]
    pub(crate) principal_type: PrincipalType,
    #[serde(default)]
    pub(crate) attributes: BTreeMap<String, String>,
    pub(crate) secret_ref: String,
    #[serde(default = "default_read_op")]
    pub(crate) operation: String,
    pub(crate) delivery_mode: Option<String>,
    /// Optional HTTP or MCP action string (`"POST api.stripe.com/v1/refunds"`,
    /// `"MCP mcp.stripe.internal/refund_charge"`) for testing `access.actions`.
    pub(crate) action: Option<String>,
    /// Optional JSON payload for testing `when.body` predicates.
    #[serde(default)]
    pub(crate) body: Option<serde_json::Value>,
}

pub(crate) fn default_workload() -> PrincipalType {
    PrincipalType::Workload
}
pub(crate) fn default_read_op() -> String {
    "read".to_string()
}

/// POST /admin/v1/explain — dry-run policy evaluation with a full
/// per-rule trace (API.md §3: "why was this denied?"). The principal
/// is synthetic — callers describe the identity they want to test.
pub(crate) async fn explain_access(
    Admin { state, ctx, .. }: Admin<perm::PoliciesRead>,
    Json(body): Json<ExplainRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let secret_ref =
        SecretRef::parse(&body.secret_ref).map_err(|e| invalid(&ctx.request_id, e.to_string()))?;
    let operation = Operation::parse(&body.operation).ok_or_else(|| {
        invalid(
            &ctx.request_id,
            format!("unknown operation '{}'", body.operation),
        )
    })?;
    let delivery = match body.delivery_mode.as_deref() {
        Some(m) => Some(
            Delivery::parse(m)
                .ok_or_else(|| invalid(&ctx.request_id, format!("unknown delivery mode '{m}'")))?,
        ),
        None => None,
    };
    let action = match body.action.as_deref() {
        Some(raw) => Some(policy::parse_action(raw).ok_or_else(|| {
            invalid(
                &ctx.request_id,
                format!("invalid action '{raw}' — expected 'METHOD host/path'"),
            )
        })?),
        None => None,
    };
    let principal = Principal {
        id: body.principal_id.clone(),
        principal_type: body.principal_type,
        attributes: body.attributes.clone(),
    };
    let mut eval = EvalContext::at(ctx.timestamp, ctx.source_ip);
    eval.action = action;
    eval.body = body.body.clone();
    let (decision, trace) = {
        let policies = state.policies.read().unwrap();
        policy::explain(
            &policies,
            &principal,
            &secret_ref,
            operation,
            delivery,
            &eval,
        )
    };

    let mut event = AuditEvent::by(&ctx, "policy.explain");
    event.set("explain_principal", principal.id.clone());
    event.set("secret_ref", secret_ref.as_full());
    event.set("decision", format!("{:?}", decision.kind));
    record_audit(&state, event).await;

    fn kind_str(k: &policy::DecisionKind) -> &'static str {
        use policy::DecisionKind::*;
        match k {
            Allow => "ALLOW",
            Deny => "DENY",
            RequireApproval => "REQUIRE_APPROVAL",
        }
    }
    Ok(Json(json!({
        "object": "policy_explain",
        "principal": {
            "id": principal.id,
            "type": serde_json::to_value(principal.principal_type)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            "attributes": principal.attributes,
        },
        "secret_ref": secret_ref.as_full(),
        "operation": operation.as_str(),
        "delivery_mode": delivery.map(|d| d.as_str()),
        "decision": {
            "kind": kind_str(&decision.kind),
            "reason": decision.reason,
            "matched_rule": decision.matched_rule,
            "policy_file": decision.policy_file,
        },
        "rules": trace,
    })))
}
