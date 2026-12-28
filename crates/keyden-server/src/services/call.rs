//! One agent call on its way through the firewall.
//!
//! `Call` is what arrived. `Action` is what it would do, which policy
//! judges, approvers read, and receipts record. `Permit` is the proof that
//! it was authorized: nothing can be sent without one, and only the
//! authorization code creates them.

use crate::services::forward;
use crate::services::registry::Service;
use crate::state::AppState;
use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderValue},
};
use keyden_core::{
    mcp::canonical_json_bytes,
    payload::Payload,
    policy,
    receipt::{sha256_hex, RequestFacts},
    token::GrantScope,
};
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
    /// The exact request, as receipts describe it.
    pub(crate) facts: RequestFacts,
    /// Identifies the exact request in approvals, receipts, and the audit log.
    pub(crate) request_hash: String,
    /// The body as policy sees it.
    pub(crate) payload: Payload,
    /// Headers the request hash covers, for an approver to read.
    pub(crate) headers: BTreeMap<String, String>,
}

/// What an MCP request adds to the description of a call.
pub(crate) struct McpContent<'a> {
    pub(crate) params: &'a serde_json::Value,
    /// Digest of the tool's definition, when it is known.
    pub(crate) tool_schema: Option<String>,
}

impl Action {
    /// Describe `call` as `target`. `label` is the method and path to show
    /// to people.
    pub(crate) fn new(
        call: Call<'_>,
        target: policy::Action,
        label: (&str, &str),
        payload: Payload,
        mcp: Option<McpContent<'_>>,
    ) -> Self {
        let service = call.service;
        let covered = forward::covered_headers(call.headers);
        let (params, tool_schema) = match mcp {
            Some(m) => (Some(m.params), m.tool_schema),
            None => (None, None),
        };
        let facts = RequestFacts {
            method: call.method.to_string(),
            upstream: format!(
                "{}://{}:{}{}",
                service.scheme, service.host, service.port, call.path
            ),
            action: format!("{} {}{}", target.method, target.host, target.path),
            query_sha256: call.query.map(|q| sha256_hex(q.as_bytes())),
            body_sha256: sha256_hex(call.body),
            params_sha256: params.map(|p| sha256_hex(&canonical_json_bytes(p))),
            tool_schema,
            headers: covered
                .iter()
                .map(|(name, value)| (name.clone(), sha256_hex(value)))
                .collect(),
        };
        Self {
            method: label.0.to_string(),
            path: label.1.to_string(),
            request_hash: facts.hash(),
            facts,
            target,
            payload,
            headers: forward::readable(&covered),
        }
    }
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
    /// The approval this call used, for the caller to see.
    pub(crate) fn approval_header(&self) -> Option<HeaderValue> {
        HeaderValue::from_str(&self.approval.as_ref()?.approval_id).ok()
    }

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
