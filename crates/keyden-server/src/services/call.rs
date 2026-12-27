//! One agent call on its way through the firewall.
//!
//! `Call` is what arrived. `Action` is what it would do, which policy
//! judges, approvers read, and receipts record. `Permit` is the proof that
//! it was authorized: nothing can be sent without one, and only the
//! authorization code creates them.

use crate::services::registry::Service;
use crate::state::AppState;
use axum::{body::Bytes, http::HeaderMap};
use keyden_core::{payload::Payload, policy, token::GrantScope};
use keyden_types::RequestContext;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(crate) struct Call<'a> {
    pub(crate) state: &'a Arc<AppState>,
    pub(crate) ctx: &'a RequestContext,
    pub(crate) grant: Option<&'a GrantScope>,
    pub(crate) service_name: &'a str,
    pub(crate) service: &'a Service,
    pub(crate) method: &'a str,
    /// Canonical path at the API, with the service prefix.
    pub(crate) path: &'a str,
    pub(crate) query: Option<&'a str>,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) body: &'a Bytes,
}

pub(crate) struct Action {
    /// What policy patterns match (`GET host/v1/customers` or
    /// `MCP host/tools/refund_charge`).
    pub(crate) target: policy::Action,
    /// How the call is labelled for people: `POST /v1/refunds`, or
    /// `MCP /tools/refund_charge`.
    pub(crate) method: String,
    pub(crate) path: String,
    /// Identifies the exact request in approvals and receipts.
    pub(crate) request_hash: String,
    pub(crate) body_sha256: String,
    /// The body as policy sees it.
    pub(crate) payload: Payload,
    /// Headers the request hash covers.
    pub(crate) headers: BTreeMap<String, String>,
}

pub(crate) struct Approved {
    pub(crate) approval_id: String,
    pub(crate) receipt_entry: serde_json::Value,
}

pub(crate) struct Permit {
    pub(super) decision: policy::Decision,
    pub(super) grant_used: bool,
    pub(super) approval: Option<Approved>,
}

impl Permit {
    pub(crate) fn label(&self) -> &'static str {
        if self.approval.is_some() {
            "approval"
        } else if self.grant_used {
            "grant"
        } else {
            "allow"
        }
    }
}
