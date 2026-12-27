//! Health of the secret backends.

use crate::authz::{perm, Admin};
use crate::error::ApiError;
use axum::Json;
use keyden_types::{Principal, PrincipalType, RequestContext};
use serde_json::{json, Value};

/// GET /admin/v1/connectors — configured backends + a live health
/// probe (`list("")`; metadata only, never values).
pub async fn list_connectors(
    Admin { state, ctx, .. }: Admin<perm::ConnectorsRead>,
) -> Result<Json<Value>, ApiError> {
    let probe_ctx = RequestContext {
        request_id: ctx.request_id.clone(),
        principal: Principal {
            id: "admin".into(),
            principal_type: PrincipalType::Human,
            attributes: Default::default(),
        },
        source_ip: None,
        timestamp: ctx.timestamp,
    };
    let mut data = Vec::new();
    for c in state.connectors.iter() {
        let (status, detail) = match c.list(&probe_ctx, "").await {
            Ok(metas) => ("ok", format!("{} entries", metas.len())),
            Err(e) => ("error", e.to_string()),
        };
        data.push(json!({
            "object": "connector",
            "backend": c.name(),
            "status": status,
            "detail": detail,
        }));
    }
    Ok(Json(json!({ "object": "list", "data": data })))
}
