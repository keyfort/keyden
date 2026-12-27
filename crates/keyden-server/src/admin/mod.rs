//! Operator endpoints that do not belong to one feature (API.md §3).
//!
//! Every handler takes [`crate::authz::Admin`], which names the permission
//! it needs.

pub(crate) mod audit;
pub(crate) mod breakglass;
pub(crate) mod connectors;
pub(crate) mod policies;
pub(crate) mod principals;
pub(crate) mod rbac;
pub(crate) mod revocations;

use crate::error::{api_error, ApiError};
use axum::http::StatusCode;
use keyden_types::RequestContext;

/// A change could not be written to disk.
fn store_failed(ctx: &RequestContext, e: impl std::fmt::Display) -> ApiError {
    api_error(
        &ctx.request_id,
        StatusCode::INTERNAL_SERVER_ERROR,
        "STORE_ERROR",
        e.to_string(),
    )
}
