//! What a policy file may contain, and what it is asked about.
//!
//! Every struct read from a file denies unknown fields. A misspelled
//! restriction that is ignored makes a rule wider than its author meant.

use super::*;
use keyden_types::PrincipalType;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::SystemTime;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    #[serde(rename = "policyVersion")]
    pub policy_version: u32,
    pub name: String,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub globals: BTreeMap<String, String>,
    /// Never enforced. Parsed only so that lint can say what to use instead.
    #[serde(default)]
    pub principals: Vec<serde_yaml::Value>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Optional global egress allowlist — when any policy file
    /// declares a non-empty `egress.allow`, EVERY proxied upstream
    /// host must match it, regardless of which rules allow the
    /// secret. This is the literal "agent can only reach these
    /// hosts" firewall guarantee.
    #[serde(default)]
    pub egress: Option<EgressPolicy>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Union of all `egress.allow` lists across policy files.
/// `None` = no file declares egress (unrestricted); `Some(list)` =
/// every proxied upstream host:port must satisfy `upstream_allowed`.
pub fn global_egress_allowlist(policies: &[PolicyFile]) -> Option<Vec<String>> {
    let lists: Vec<&[String]> = policies
        .iter()
        .filter_map(|p| p.egress.as_ref())
        .map(|e| e.allow.as_slice())
        .filter(|l| !l.is_empty())
        .collect();
    if lists.is_empty() {
        None
    } else {
        Some(lists.concat())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub effect: Effect,
    #[serde(default)]
    pub when: Option<WhenClause>,
    pub access: Access,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhenClause {
    #[serde(default)]
    pub principal: Option<WhenPrincipal>,
    #[serde(default)]
    pub source_cidr: Vec<String>,
    #[serde(default)]
    pub time: Option<String>,
    #[serde(default)]
    pub env: Option<String>,
    /// Typed JSON payload predicates matched against the request body
    /// (REST `/p/{service}/*`) or MCP tool/prompt/resource parameters
    /// (`args.<field>` → `params.arguments.<field>`).
    #[serde(default)]
    pub body: BTreeMap<String, crate::predicate::Predicate>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhenPrincipal {
    #[serde(rename = "type", default)]
    pub principal_type: Option<PrincipalType>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub operations: Vec<String>,
    #[serde(default)]
    pub delivery: Vec<String>,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default)]
    pub min_approvals: Option<u32>,
    /// Egress allowlist for `delivery: proxy` — glob patterns matched
    /// against the upstream `host` (or `host:port`). Empty = any host.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Capability patterns `"METHOD host/path-glob"` (e.g.
    /// `"GET api.stripe.com/v1/customers/*"`, `"DELETE *"`). Non-empty
    /// restricts the rule to proxied upstream actions; requests
    /// without an action context (inject/list) never match.
    /// Empty = no action restriction.
    #[serde(default)]
    pub actions: Vec<String>,
    /// How a `require_approval` rule's grant is bound:
    /// `"secret"` (default — reusable time-boxed grant token) or
    /// `"exact_request"` (single-use grant bound to
    /// method+host+path+body hash, approved live on the wire).
    #[serde(default)]
    pub approval_binding: Option<String>,
    /// Per-action rate quotas: action pattern → `"N/unit"` spec
    /// (e.g. `"POST api.stripe.com/v1/refunds": "5/hour"`). Units:
    /// `second(s)`, `minute(s)`, `hour(s)`, `day(s)`. The first quota
    /// pattern matching the request's action governs; counted per
    /// principal. Empty = unlimited.
    #[serde(default)]
    pub action_quotas: BTreeMap<String, String>,
}

impl Access {
    /// True when this rule binds approvals to an exact upstream
    /// request hash (`approval_binding: exact_request`) rather than a
    /// reusable secret-scoped grant token.
    #[must_use]
    pub fn is_exact_request_binding(&self) -> bool {
        self.approval_binding.as_deref() == Some("exact_request")
    }
}

/// An upstream API action a proxied request performs — the capability
/// `access.actions` patterns are matched against. `path` includes the
/// leading `/` and excludes the query string (the query is bound into
/// the approval request hash instead).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// Uppercase HTTP method.
    pub method: String,
    /// Upstream hostname (no port).
    pub host: String,
    /// URL path with leading `/`.
    pub path: String,
}

/// Transport metadata a policy `when` clause can match on.
/// Everything here comes from the request, never from the caller —
/// a principal cannot forge its own source IP or request time.
#[derive(Debug, Clone)]
pub struct EvalContext {
    /// Client IP for `when.source_cidr`.
    pub source_ip: Option<IpAddr>,
    /// Request time for `when.time`.
    pub timestamp: SystemTime,
    /// Upstream action for `access.actions` — `None` for non-proxy
    /// operations (inject/list/explain without `--action`).
    pub action: Option<Action>,
    /// Parsed JSON payload for `when.body` predicates.
    pub body: Option<serde_json::Value>,
    /// There is a body, but the broker cannot tell what is in it. Rules
    /// that restrict then apply, and rules that allow do not.
    pub body_opaque: bool,
    /// Discovery-mode flag (`tools/list`, `resources/list`, `prompts/list`):
    /// when `true`, `allow`/`require_approval` rules ignore `when.body`
    /// (a tool conditionally allowed for some args stays discoverable),
    /// while `deny` rules with non-empty `when.body` do NOT hide the tool
    /// (only unconditional denies suppress discovery). Never set for
    /// actual invocations (`tools/call`, HTTP requests).
    pub ignore_body_predicates: bool,
}

impl EvalContext {
    /// Current time, no source IP — CLI/tests.
    #[must_use]
    pub fn now() -> Self {
        Self {
            source_ip: None,
            timestamp: SystemTime::now(),
            action: None,
            body: None,
            body_opaque: false,
            ignore_body_predicates: false,
        }
    }

    /// Fixed context for deterministic `policy test` runs.
    #[must_use]
    pub fn at(timestamp: SystemTime, source_ip: Option<IpAddr>) -> Self {
        Self {
            source_ip,
            timestamp,
            action: None,
            body: None,
            body_opaque: false,
            ignore_body_predicates: false,
        }
    }

    /// Attach an upstream action to this evaluation context.
    #[must_use]
    pub fn with_action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    /// Attach a parsed JSON request body for `when.body` predicates.
    #[must_use]
    pub fn with_body(mut self, body: serde_json::Value) -> Self {
        self.body = Some(body);
        self
    }

    /// Attach a request body as the broker understood it.
    #[must_use]
    pub fn with_payload(mut self, payload: crate::payload::Payload) -> Self {
        use crate::payload::Payload;
        (self.body, self.body_opaque) = match payload {
            Payload::Empty => (None, false),
            Payload::Fields(v) => (Some(v), false),
            Payload::Opaque => (None, true),
        };
        self
    }

    /// Enable discovery-mode visibility checks (used only for MCP `*/list`
    /// response filtering — never for runtime invocation enforcement).
    #[must_use]
    pub fn for_discovery(mut self) -> Self {
        self.ignore_body_predicates = true;
        self
    }
}

/// How the secret material will be delivered — governs `access.delivery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Inject,
    Proxy,
}

impl Delivery {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "inject" => Some(Self::Inject),
            "proxy" => Some(Self::Proxy),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Inject => "inject",
            Self::Proxy => "proxy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub kind: DecisionKind,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub policy_file: Option<String>,
    /// Resolved per-action quota from the matched rule, if any.
    pub action_quota: Option<ActionQuota>,
}

impl Decision {
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            kind: DecisionKind::Deny,
            reason: reason.into(),
            matched_rule: None,
            policy_file: None,
            action_quota: None,
        }
    }
}
