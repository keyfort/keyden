//! Policy engine — YAML policies in git, compiled at load, evaluated per
//! request. See POLICY.md for the full spec.
//!
//! Evaluation order (fail-closed):
//!   1. Any matching `deny` rule          → DENY
//!   2. Any matching `require_approval`   → REQUIRE_APPROVAL
//!   3. Any matching `allow` rule         → ALLOW
//!   4. No match                          → DENY (default-deny)

use keyden_types::{Operation, Principal, PrincipalType, SecretRef};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use walkdir::WalkDir;

// ---------- Policy file schema (mirrors POLICY.md) ----------

#[derive(Debug, Deserialize)]
pub struct PolicyFile {
    #[serde(rename = "policyVersion")]
    pub policy_version: u32,
    pub name: String,
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub globals: BTreeMap<String, String>,
    #[serde(default)]
    pub principals: Vec<PrincipalSelector>,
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
pub struct PrincipalSelector {
    #[serde(rename = "type", default)]
    pub principal_type: Option<PrincipalType>,
    #[serde(default)]
    pub match_: PrincipalMatch,
}

#[derive(Debug, Default, Deserialize)]
pub struct PrincipalMatch {
    #[serde(default)]
    pub attributes: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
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
pub struct WhenPrincipal {
    #[serde(rename = "type", default)]
    pub principal_type: Option<PrincipalType>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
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

// ---------- Evaluation context ----------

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

// ---------- Decision ----------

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

// ---------- Loading ----------

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to read policy dir {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("failed to parse policy file {0}: {1}")]
    Parse(PathBuf, serde_yaml::Error),
}

/// Recursively load every `*.yaml` / `*.yml` under `dir`. `import` is
/// not supported and lint rejects it.
pub fn load_policies(dir: &Path) -> Result<Vec<PolicyFile>, PolicyError> {
    Ok(load_policy_files(dir)?
        .into_iter()
        .map(|(_, p)| p)
        .collect())
}

/// Like [`load_policies`], keeping the path each policy came from.
pub fn load_policy_files(dir: &Path) -> Result<Vec<(std::path::PathBuf, PolicyFile)>, PolicyError> {
    let mut files = Vec::new();
    for entry in WalkDir::new(dir)
        .sort_by_file_name()
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        let is_yaml = path
            .extension()
            .map(|e| e == "yaml" || e == "yml")
            .unwrap_or(false);
        if !is_yaml || !path.is_file() {
            continue;
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| PolicyError::Io(path.to_path_buf(), e))?;
        let parsed: PolicyFile =
            serde_yaml::from_str(&text).map_err(|e| PolicyError::Parse(path.to_path_buf(), e))?;
        files.push((path.to_path_buf(), parsed));
    }
    Ok(files)
}

// ---------- Validation (lint) ----------

/// Static checks run at load and via `broker policy lint`.
///
/// Anything parsed but not yet enforced is a lint ERROR, not a warning —
/// a policy author must never believe a control exists when it doesn't.
pub fn lint(policies: &[PolicyFile]) -> Vec<String> {
    let mut errors = Vec::new();
    for p in policies {
        if p.policy_version != 1 {
            errors.push(format!(
                "policy '{}': unsupported policyVersion {}",
                p.name, p.policy_version
            ));
        }
        if !p.imports.is_empty() {
            errors.push(format!(
                "policy '{}': imports are not yet supported (lands in a later sprint)",
                p.name
            ));
        }
        if !p.globals.is_empty() {
            errors.push(format!("policy '{}': globals are not yet enforced", p.name));
        }
        for rule in &p.rules {
            if rule.effect == Effect::RequireApproval
                && (rule.access.approvers.is_empty()
                    || rule.access.min_approvals.unwrap_or(1) as usize
                        > rule.access.approvers.len())
            {
                errors.push(format!(
                    "policy '{}': rule '{}' requires approval but approvers missing \
                     or min_approvals > approver count",
                    p.name, rule.name
                ));
            }
            for op in &rule.access.operations {
                match op.as_str() {
                    "read" | "list" | "*" => {}
                    "write" | "rotate" => errors.push(format!(
                        "policy '{}': rule '{}' uses op '{}' which is not enabled in v1 \
                         (read/list only)",
                        p.name, rule.name, op
                    )),
                    _ => errors.push(format!(
                        "policy '{}': rule '{}' has unknown operation '{}'",
                        p.name, rule.name, op
                    )),
                }
            }
            if let Some(w) = &rule.when {
                for cidr in &w.source_cidr {
                    if cidr.parse::<ipnet::IpNet>().is_err() {
                        errors.push(format!(
                            "policy '{}': rule '{}' has invalid CIDR '{}'",
                            p.name, rule.name, cidr
                        ));
                    }
                }
                if let Some(t) = &w.time {
                    if parse_time_window(t).is_none() {
                        errors.push(format!(
                            "policy '{}': rule '{}' has unsupported when.time '{}' \
                             — only 'HH:MM-HH:MM' daily windows (UTC) are enforced in v1",
                            p.name, rule.name, t
                        ));
                    }
                }
                for msg in crate::predicate::validate_map(&w.body) {
                    errors.push(format!("policy '{}': rule '{}' {msg}", p.name, rule.name));
                }
            }
            if let Some(ttl) = &rule.access.ttl {
                if parse_duration_secs(ttl).is_none() {
                    errors.push(format!(
                        "policy '{}': rule '{}' has invalid access.ttl '{}' \
                         — expected durations like '30m', '1h', '1h30m'",
                        p.name, rule.name, ttl
                    ));
                }
            }
            for up in &rule.access.upstreams {
                if up.is_empty() {
                    errors.push(format!(
                        "policy '{}': rule '{}' has an empty upstream pattern",
                        p.name, rule.name
                    ));
                }
            }
            for act in &rule.access.actions {
                if parse_action_pattern(act).is_none() {
                    errors.push(format!(
                        "policy '{}': rule '{}' has invalid access.actions entry '{}' \
                         — expected 'METHOD host/path-glob' or 'METHOD *'",
                        p.name, rule.name, act
                    ));
                }
            }
            for (pattern, spec) in &rule.access.action_quotas {
                if parse_action_pattern(pattern).is_none() {
                    errors.push(format!(
                        "policy '{}': rule '{}' has invalid action_quotas key '{}' \
                         — expected 'METHOD host/path-glob' or 'METHOD *'",
                        p.name, rule.name, pattern
                    ));
                }
                if parse_quota_spec(spec).is_none() {
                    errors.push(format!(
                        "policy '{}': rule '{}' has invalid action_quotas spec '{}' \
                         for key '{}' — expected 'N/unit' (e.g. '5/hour')",
                        p.name, rule.name, spec, pattern
                    ));
                }
            }
            if let Some(binding) = &rule.access.approval_binding {
                if !["secret", "exact_request"].contains(&binding.as_str()) {
                    errors.push(format!(
                        "policy '{}': rule '{}' has unknown approval_binding '{}' \
                         — expected 'secret' or 'exact_request'",
                        p.name, rule.name, binding
                    ));
                } else if rule.effect != Effect::RequireApproval {
                    errors.push(format!(
                        "policy '{}': rule '{}' sets approval_binding '{}' \
                         but effect is not require_approval",
                        p.name, rule.name, binding
                    ));
                } else if binding == "exact_request"
                    && !rule.access.delivery.is_empty()
                    && !rule
                        .access
                        .delivery
                        .iter()
                        .any(|d| d == "proxy" || d == "any")
                {
                    errors.push(format!(
                        "policy '{}': rule '{}' uses approval_binding 'exact_request' \
                         which requires proxy delivery",
                        p.name, rule.name
                    ));
                }
            }
            if !rule.access.delivery.is_empty() {
                for d in &rule.access.delivery {
                    if !["inject", "proxy", "any"].contains(&d.as_str()) {
                        errors.push(format!(
                            "policy '{}': rule '{}' has unknown delivery mode '{}'",
                            p.name, rule.name, d
                        ));
                    }
                }
            }
        }
    }
    errors
}

// ---------- Evaluation ----------

/// Evaluate all policies for a request. Returns the decision plus the
/// rule that produced it (for audit `matched_rule`).
///
/// `delivery` is `None` for non-delivery operations (e.g. `list`) —
/// delivery-restricted rules are skipped for those.
pub fn evaluate(
    policies: &[PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
) -> Decision {
    // 1. Deny rules win over everything.
    if let Some((file, rule)) = find_match(
        policies,
        principal,
        secret_ref,
        operation,
        delivery,
        eval,
        Effect::Deny,
    ) {
        return Decision {
            kind: DecisionKind::Deny,
            reason: format!("denied by rule '{}'", rule.name),
            matched_rule: Some(rule.name.clone()),
            policy_file: Some(file.name.clone()),
            action_quota: action_quota_for(&rule.access.action_quotas, eval.action.as_ref()),
        };
    }

    // 2. Approval rules.
    if let Some((file, rule)) = find_match(
        policies,
        principal,
        secret_ref,
        operation,
        delivery,
        eval,
        Effect::RequireApproval,
    ) {
        return Decision {
            kind: DecisionKind::RequireApproval,
            reason: format!("approval required by rule '{}'", rule.name),
            matched_rule: Some(rule.name.clone()),
            policy_file: Some(file.name.clone()),
            action_quota: action_quota_for(&rule.access.action_quotas, eval.action.as_ref()),
        };
    }

    // 3. Allow rules.
    if let Some((file, rule)) = find_match(
        policies,
        principal,
        secret_ref,
        operation,
        delivery,
        eval,
        Effect::Allow,
    ) {
        return Decision {
            kind: DecisionKind::Allow,
            reason: format!("allowed by rule '{}'", rule.name),
            matched_rule: Some(rule.name.clone()),
            policy_file: Some(file.name.clone()),
            action_quota: action_quota_for(&rule.access.action_quotas, eval.action.as_ref()),
        };
    }

    // 4. Default deny.
    Decision::deny("no matching allow rule")
}

/// The first rule of `effect` matching this request, if any — used
/// to read rule metadata (approvers, ttl, upstreams) that `Decision`
/// doesn't carry.
pub fn matching_rule<'a>(
    policies: &'a [PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
    effect: Effect,
) -> Option<&'a Rule> {
    find_match(
        policies, principal, secret_ref, operation, delivery, eval, effect,
    )
    .map(|(_, rule)| rule)
}

/// Upstream host allowlist declared by the rule that governs this
/// request for the given effect. `None` = no rule of that effect
/// matched (the decision already denies); `Some(&[])` = the matched
/// rule imposes no upstream restriction.
pub fn governing_upstreams<'a>(
    policies: &'a [PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
    effect: Effect,
) -> Option<&'a [String]> {
    find_match(
        policies, principal, secret_ref, operation, delivery, eval, effect,
    )
    .map(|(_, rule)| rule.access.upstreams.as_slice())
}

/// Does `host` (or `host:port`) satisfy a rule's upstream allowlist?
/// Empty allowlist = unrestricted. Matching tries both the bare host
/// and `host:port` so policies can pin ports when they need to.
pub fn upstream_allowed(allowlist: &[String], host: &str, port: u16) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let host_port = format!("{host}:{port}");
    allowlist
        .iter()
        .any(|pat| wildcard_match(pat, host) || wildcard_match(pat, &host_port))
}

/// Normalize an MCP action path so shorthand patterns like
/// `"MCP host/refund_charge"` and `"MCP host/delete_*"` map cleanly onto
/// `"/tools/refund_charge"` and `"/tools/delete_*"`, while explicit
/// namespaces (`"/tools/..."`, `"/resources/..."`, `"/prompts/..."`,
/// `"/rpc/..."`) and root wildcards (`"/*"`) stay intact.
#[must_use]
pub fn normalize_mcp_action_path(path: &str) -> String {
    if path == "/"
        || path == "/*"
        || path == "/tools"
        || path == "/resources"
        || path == "/prompts"
        || path == "/rpc"
        || path.starts_with("/tools/")
        || path.starts_with("/resources/")
        || path.starts_with("/prompts/")
        || path.starts_with("/rpc/")
    {
        path.to_string()
    } else {
        format!("/tools{path}")
    }
}

/// Parse an `access.actions` pattern `"METHOD target"` where target is
/// `*` or `host[/path-glob]` (method may be `*`). Returns
/// `(method, host, path)` — `path` is `None` when the pattern names a
/// bare host (matches any path on it).
///
/// For `MCP` patterns, shorthand paths without an explicit MCP namespace
/// (`"MCP host/refund_charge"`) normalize to `"/tools/refund_charge"`.
pub fn parse_action_pattern(pattern: &str) -> Option<(String, String, Option<String>)> {
    let (method, target) = pattern.split_once(' ')?;
    let method = method.trim().to_ascii_uppercase();
    if method.is_empty() || target.trim().is_empty() {
        return None;
    }
    let target = target.trim();
    if target == "*" {
        return Some((method, "*".to_string(), None));
    }
    let (host, path) = match target.split_once('/') {
        Some((h, p)) => {
            let raw = format!("/{p}");
            let normalized = if method == "MCP" {
                normalize_mcp_action_path(&raw)
            } else {
                raw
            };
            (h, Some(normalized))
        }
        None => (target, None),
    };
    if host.is_empty() {
        return None;
    }
    Some((method, host.to_string(), path))
}

/// Does `action` satisfy one `access.actions` pattern?
fn action_pattern_matches(pattern: &str, action: &Action) -> bool {
    let Some((method, host, path)) = parse_action_pattern(pattern) else {
        return false;
    };
    if method != "*" && method != action.method {
        return false;
    }
    if host == "*" {
        return true;
    }
    if !wildcard_match(&host, &action.host) {
        return false;
    }
    match path {
        None => true,
        Some(p) => wildcard_match(&p, &action.path),
    }
}

/// Does `action` match any pattern in `access.actions`?
#[must_use]
pub fn action_allowed(patterns: &[String], action: &Action) -> bool {
    patterns.iter().any(|p| action_pattern_matches(p, action))
}

/// Does a rule that restricts cover `action`, however it is spelled?
///
/// APIs commonly ignore a trailing slash, path parameters after `;`, and
/// letter case. A rule that denies or holds a request must not be avoided
/// by using one of those spellings, so it matches them all. Rules that
/// allow match the path exactly as sent.
#[must_use]
pub fn action_restricted(patterns: &[String], action: &Action) -> bool {
    if action_allowed(patterns, action) {
        return true;
    }
    if action.method == "MCP" {
        return false;
    }
    let bare: Vec<&str> = action
        .path
        .split('/')
        .map(|seg| seg.split(';').next().unwrap_or(seg))
        .collect();
    let mut path = bare.join("/").to_lowercase();
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    let plain = Action {
        method: action.method.clone(),
        host: action.host.to_lowercase(),
        path,
    };
    patterns
        .iter()
        .any(|p| action_pattern_matches(&lower_target(p), &plain))
}

/// Lowercase the host and path of a pattern, and drop a trailing slash.
fn lower_target(pattern: &str) -> String {
    match pattern.split_once(' ') {
        Some((method, target)) => {
            let target = target.trim().to_lowercase();
            let target = match target.strip_suffix('/') {
                Some(t) if t.contains('/') => t.to_string(),
                _ => target,
            };
            format!("{method} {target}")
        }
        None => pattern.to_string(),
    }
}

/// A resolved per-action quota carried on `Decision` so the server can
/// enforce it without re-matching rules.
#[derive(Debug, Clone)]
pub struct ActionQuota {
    /// The `access.action_quotas` key pattern that matched.
    pub pattern: String,
    /// Max hits per window.
    pub max: u32,
    /// Window length in seconds.
    pub window_secs: u64,
}

/// Parse a quota spec `"N/unit"` → `(max, window_secs)`.
/// Units: `second(s)`/`s`, `minute(s)`/`m`, `hour(s)`/`h`, `day(s)`/`d`.
pub fn parse_quota_spec(spec: &str) -> Option<(u32, u64)> {
    let (n, unit) = spec.split_once('/')?;
    let max: u32 = n.trim().parse().ok().filter(|&v| v > 0)?;
    let unit = unit.trim().to_ascii_lowercase();
    let secs = match unit.as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86400,
        _ => return None,
    };
    Some((max, secs))
}

/// Specificity key for ranking matching `access.action_quotas` patterns.
///
/// Prefers more concrete (non-wildcard) characters, an exact HTTP method,
/// an exact host, and finally pattern length + lexicographic order so
/// `"GET api.stripe.com/*"` always beats `"* api.stripe.com/*"` and
/// ties break deterministically.
fn quota_pattern_specificity(pattern: &str) -> (usize, bool, bool, usize, &str) {
    let literal_chars = pattern
        .chars()
        .filter(|&c| c != '*' && c != '?' && !c.is_whitespace())
        .count();
    let (exact_method, exact_host) = parse_action_pattern(pattern)
        .map(|(m, h, _)| (m != "*", !h.contains('*') && !h.contains('?')))
        .unwrap_or((false, false));
    (
        literal_chars,
        exact_method,
        exact_host,
        pattern.len(),
        pattern,
    )
}

/// Most specific `access.action_quotas` entry whose pattern matches
/// `action`. A catch-all `"* *"` never shadows a targeted rule.
fn action_quota_for(
    quotas: &BTreeMap<String, String>,
    action: Option<&Action>,
) -> Option<ActionQuota> {
    let action = action?;
    quotas
        .iter()
        .filter(|(pattern, _)| action_restricted(std::slice::from_ref(pattern), action))
        .filter_map(|(pattern, spec)| {
            parse_quota_spec(spec).map(|(max, window_secs)| (pattern, max, window_secs))
        })
        .max_by(|(pa, _, _), (pb, _, _)| {
            quota_pattern_specificity(pa).cmp(&quota_pattern_specificity(pb))
        })
        .map(|(pattern, max, window_secs)| ActionQuota {
            pattern: pattern.clone(),
            max,
            window_secs,
        })
}

/// Canonicalize and validate an upstream HTTP path BEFORE both policy
/// evaluation (`access.actions`) and upstream forwarding so Keyden
/// and the upstream server can never disagree on which resource a
/// path refers to.
///
/// Rejects:
/// - control characters, backslashes, query/fragment delimiters
/// - percent-encoded path delimiters (`%2f`, `%5c`) or NUL (`%00`)
/// - dot segments (`.`, `..`) in raw OR percent-encoded form
///   (`%2e`, `.%2e`, `%2e.`, `%2e%2e`)
///
/// Percent-encoded letters, digits, and `-._~` are decoded (RFC 3986
/// section 6.2.2.2), so `/v1/%72efunds` is `/v1/refunds` to the rules and
/// to the API alike.
pub fn canonicalize_action_path(raw: &str) -> Result<String, &'static str> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("path contains control characters");
    }
    if raw.contains('\\') || raw.contains('?') || raw.contains('#') {
        return Err("path contains forbidden delimiter");
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%2f") || lower.contains("%5c") {
        return Err("path contains encoded delimiter or NUL byte");
    }
    let raw = decode_unreserved(raw)?;
    let trailing_slash = raw.len() > 1 && raw.ends_with('/');
    let mut out = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        // Decode %2e/%2E to catch encoded dot-segments like `.%2e` or `%2e%2e`.
        let normalized_dots = seg.replace("%2e", ".").replace("%2E", ".");
        if normalized_dots == "." || normalized_dots == ".." {
            return Err("path traversal segment is not allowed");
        }
        out.push(seg);
    }
    if out.is_empty() {
        return Ok("/".to_string());
    }
    let mut joined = format!("/{}", out.join("/"));
    if trailing_slash {
        joined.push('/');
    }
    Ok(joined)
}

/// Decode `%XX` for unreserved characters and uppercase the rest.
fn decode_unreserved(raw: &str) -> Result<String, &'static str> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let hex = rest
            .get(i + 1..i + 3)
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("path contains an incomplete percent-encoding")?;
        let byte = u8::from_str_radix(hex, 16).map_err(|_| "invalid percent-encoding")?;
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&hex.to_ascii_uppercase());
        }
        rest = &rest[i + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Validate an MCP action path (e.g. `/tools/refund_charge` or
/// `/resources/db://prod/users`). Rejects control bytes, NUL, backslashes,
/// and path-traversal dot segments while preserving URI schemes (`://`).
pub fn canonicalize_mcp_action_path(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err("MCP action path must start with '/'");
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("MCP action path contains control characters");
    }
    if raw.contains('\\') || raw.contains('\0') {
        return Err("MCP action path contains forbidden delimiter");
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%5c") {
        return Err("MCP action path contains encoded control byte");
    }
    for seg in raw.split('/') {
        let normalized_dots = seg.replace("%2e", ".").replace("%2E", ".");
        if normalized_dots == "." || normalized_dots == ".." {
            return Err("MCP action path traversal segment is not allowed");
        }
    }
    Ok(normalize_mcp_action_path(raw))
}

/// Parse a concrete action `"METHOD host/path"` for `policy test` and
/// `/admin/v1/explain` simulations. Unlike patterns this is a request,
/// not a glob.
#[must_use]
pub fn parse_action(spec: &str) -> Option<Action> {
    let (method, target) = spec.split_once(' ')?;
    let method = method.trim().to_ascii_uppercase();
    let target = target.trim();
    if method.is_empty() || target.is_empty() || target == "*" {
        return None;
    }
    let (host, raw_path) = match target.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (target, "/".to_string()),
    };
    if host.is_empty() {
        return None;
    }
    let path = if method == "MCP" {
        canonicalize_mcp_action_path(&raw_path).ok()?
    } else {
        canonicalize_action_path(&raw_path).ok()?
    };
    Some(Action {
        method,
        host: host.to_string(),
        path,
    })
}

/// Parse a duration spec like `"90s"`, `"30m"`, `"1h"`, `"1h30m"`,
/// `"2d"` into seconds. Returns `None` on malformed input — lint
/// rejects those at load time.
pub fn parse_duration_secs(spec: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut digits = String::new();
    let mut seen = false;
    for c in spec.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let n: u64 = digits.parse().ok()?;
        digits.clear();
        let mult = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(mult)?)?;
        seen = true;
    }
    if !digits.is_empty() || !seen {
        return None;
    }
    Some(total)
}

/// One rule's verdict in an `explain` trace (API.md §3
/// `/admin/v1/explain`): which clauses matched or the first reason
/// the rule did not apply.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RuleTrace {
    pub policy_file: String,
    pub rule: String,
    /// "allow" | "deny" | "require_approval"
    pub effect: String,
    pub matched: bool,
    /// "matched" or the first failing clause, e.g.
    /// "secret 'aws-sm/prod/*' did not match 'static/dev/test'".
    pub reason: String,
}

/// Dry-run evaluation with a full per-rule trace — powers
/// `/admin/v1/explain` ("why was this denied?"). The final `Decision`
/// is identical to [`evaluate`].
pub fn explain(
    policies: &[PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
) -> (Decision, Vec<RuleTrace>) {
    let trace: Vec<RuleTrace> = policies
        .iter()
        .flat_map(|file| {
            file.rules.iter().map(move |rule| {
                let reason =
                    rule_match_reason(rule, principal, secret_ref, operation, delivery, eval);
                let effect = match rule.effect {
                    Effect::Allow => "allow",
                    Effect::Deny => "deny",
                    Effect::RequireApproval => "require_approval",
                };
                RuleTrace {
                    policy_file: file.name.clone(),
                    rule: rule.name.clone(),
                    effect: effect.to_string(),
                    matched: reason.is_none(),
                    reason: reason.unwrap_or_else(|| "matched".to_string()),
                }
            })
        })
        .collect();
    let decision = evaluate(policies, principal, secret_ref, operation, delivery, eval);
    (decision, trace)
}

fn find_match<'a>(
    policies: &'a [PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
    effect: Effect,
) -> Option<(&'a PolicyFile, &'a Rule)> {
    for file in policies {
        for rule in &file.rules {
            if rule.effect != effect {
                continue;
            }
            if rule_matches(rule, principal, secret_ref, operation, delivery, eval) {
                return Some((file, rule));
            }
        }
    }
    None
}

fn rule_matches(
    rule: &Rule,
    principal: &Principal,
    secret_ref: &SecretRef,
    op: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
) -> bool {
    rule_match_reason(rule, principal, secret_ref, op, delivery, eval).is_none()
}

/// `None` when the rule matches; `Some(reason)` naming the first
/// failing clause otherwise. Order mirrors `rule_matches`.
fn rule_match_reason(
    rule: &Rule,
    principal: &Principal,
    secret_ref: &SecretRef,
    op: Operation,
    delivery: Option<Delivery>,
    eval: &EvalContext,
) -> Option<String> {
    // Secret + operation match
    let full = secret_ref.as_full();
    let secret_ok = rule
        .access
        .secrets
        .iter()
        .any(|pat| wildcard_match(pat, &full) || wildcard_match(pat, &secret_ref.path));
    if !secret_ok {
        return Some(format!(
            "no secret pattern matched '{}'",
            secret_ref.as_full()
        ));
    }
    let op_ok = rule
        .access
        .operations
        .iter()
        .any(|o| o == "*" || Operation::parse(o) == Some(op));
    if !op_ok {
        return Some(format!(
            "operation '{}' not in [{}]",
            op.as_str(),
            rule.access.operations.join(", ")
        ));
    }

    // Delivery mode: empty list = any mode; "any" = wildcard.
    // `None` delivery (non-delivery ops like list) skips the check.
    if let Some(d) = delivery {
        let delivery_ok = rule.access.delivery.is_empty()
            || rule
                .access
                .delivery
                .iter()
                .any(|m| m == "any" || Delivery::parse(m) == Some(d));
        if !delivery_ok {
            return Some(format!(
                "delivery '{}' not in [{}]",
                d.as_str(),
                rule.access.delivery.join(", ")
            ));
        }
    }

    // Capability actions: non-empty `access.actions` only matches
    // proxied requests whose method+host+path satisfy a pattern.
    if !rule.access.actions.is_empty() {
        let ok = eval.action.as_ref().is_some_and(|a| match rule.effect {
            Effect::Allow => action_allowed(&rule.access.actions, a),
            Effect::Deny | Effect::RequireApproval => action_restricted(&rule.access.actions, a),
        });
        if !ok {
            return Some(match &eval.action {
                Some(a) => format!(
                    "action '{} {}{}' not matched by access.actions",
                    a.method, a.host, a.path
                ),
                None => "rule requires an upstream action (access.actions)".to_string(),
            });
        }
    }

    // `when` clause (optional)
    match &rule.when {
        None => None,
        Some(w) => when_match_reason(w, rule.effect, principal, eval),
    }
}

/// `None` when the `when` clause passes; `Some(reason)` for the first
/// failing condition.
fn when_match_reason(
    w: &WhenClause,
    effect: Effect,
    principal: &Principal,
    eval: &EvalContext,
) -> Option<String> {
    if let Some(wp) = &w.principal {
        if let Some(t) = wp.principal_type {
            if principal.principal_type != t {
                return Some(format!(
                    "principal type {:?} != required {:?}",
                    principal.principal_type, t
                ));
            }
        }
        for (key, allowed) in &wp.attributes {
            match principal.attributes.get(key) {
                Some(v) if allowed.iter().any(|pat| wildcard_match(pat, v)) => {}
                _ => {
                    return Some(format!(
                        "attribute '{}' = '{}' did not match [{}]",
                        key,
                        principal
                            .attributes
                            .get(key)
                            .map_or("<unset>", String::as_str),
                        allowed.join(", ")
                    ))
                }
            }
        }
    }
    // env: matches the principal's `env` attribute (see attribute-mapping.md).
    if let Some(env) = &w.env {
        match principal.attributes.get("env") {
            Some(v) if v == env => {}
            _ => {
                return Some(format!(
                    "env '{}' != required '{}'",
                    principal
                        .attributes
                        .get("env")
                        .map_or("<unset>", String::as_str),
                    env
                ))
            }
        }
    }
    // source_cidr: client IP must fall inside at least one listed CIDR.
    // Unknown source IP never matches a CIDR clause (fail-closed).
    if !w.source_cidr.is_empty() {
        let Some(ip) = eval.source_ip else {
            return Some("source_ip unknown, cannot satisfy source_cidr".to_string());
        };
        let cidr_ok = w
            .source_cidr
            .iter()
            .filter_map(|c| c.parse::<ipnet::IpNet>().ok())
            .any(|net| net.contains(&ip));
        if !cidr_ok {
            return Some(format!("source_ip {ip} outside source_cidr"));
        }
    }
    // time: "HH:MM-HH:MM" UTC daily window; wraps past midnight.
    if let Some(spec) = &w.time {
        if !time_window_matches(spec, eval.timestamp) {
            return Some(format!("outside time window '{spec}' (UTC)"));
        }
    }
    // body: typed JSON payload predicates (REST JSON body or MCP args).
    if !w.body.is_empty() {
        if eval.ignore_body_predicates {
            // Discovery mode (`tools/list`, `resources/list`, `prompts/list`):
            // A conditional `deny` (one gated on runtime payload args) must NOT
            // suppress discovery of a tool that is allowed for other payloads;
            // only unconditional denies hide items from `*/list`. Conversely,
            // conditional `allow`/`require_approval` rules keep the item visible.
            if effect == Effect::Deny {
                return Some(
                    "conditional deny with when.body skipped during discovery".to_string(),
                );
            }
        } else {
            use crate::predicate::{judge_map, Verdict};
            let verdict = if eval.body_opaque {
                Verdict::Unknown("the body could not be read".to_string())
            } else {
                judge_map(&w.body, eval.body.as_ref())
            };
            match verdict {
                Verdict::Match => {}
                Verdict::NoMatch(reason) => return Some(reason),
                // Not knowing is a reason to restrict, never to allow.
                Verdict::Unknown(reason) if effect == Effect::Allow => return Some(reason),
                Verdict::Unknown(_) => {}
            }
        }
    }
    None
}

/// Discovery visibility helper for MCP `tools/list`, `resources/list`, and
/// `prompts/list` response filtering.
///
/// Returns `true` iff `principal` is either allowed or able to request
/// approval for `action` on `secret_ref` (and is not unconditionally denied).
#[must_use]
pub fn is_mcp_target_visible(
    policies: &[PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    action: Action,
    base_eval: &EvalContext,
) -> bool {
    let eval = base_eval.clone().with_action(action).for_discovery();
    let d = evaluate(
        policies,
        principal,
        secret_ref,
        Operation::Read,
        Some(Delivery::Proxy),
        &eval,
    );
    matches!(d.kind, DecisionKind::Allow | DecisionKind::RequireApproval)
}

/// Does `principal` have at least one non-deny proxy rule for `secret_ref`
/// that can authorize an MCP action on `host` (allowing safe MCP lifecycle
/// methods like `initialize`, `ping`, `tools/list` while remaining default-deny
/// for principals with no access to the service)?
///
/// Unconditional whole-service `deny` rules (no `when.body`, and `actions`
/// either empty or covering all MCP operations on `host`) win over any
/// allow rule — preserving Keyden's deny-wins invariant on lifecycle calls.
#[must_use]
pub fn has_mcp_service_access(
    policies: &[PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    host: &str,
    port: u16,
    base_eval: &EvalContext,
) -> bool {
    let discovery_eval = EvalContext {
        source_ip: base_eval.source_ip,
        timestamp: base_eval.timestamp,
        action: None,
        body: None,
        body_opaque: false,
        ignore_body_predicates: true,
    };
    let full = secret_ref.as_full();
    let rule_base_matches = |rule: &Rule| -> bool {
        let secret_ok = rule
            .access
            .secrets
            .iter()
            .any(|pat| wildcard_match(pat, &full) || wildcard_match(pat, &secret_ref.path));
        if !secret_ok {
            return false;
        }
        let op_ok = rule
            .access
            .operations
            .iter()
            .any(|o| o == "*" || Operation::parse(o) == Some(Operation::Read));
        if !op_ok {
            return false;
        }
        let delivery_ok = rule.access.delivery.is_empty()
            || rule
                .access
                .delivery
                .iter()
                .any(|m| m == "any" || Delivery::parse(m) == Some(Delivery::Proxy));
        if !delivery_ok {
            return false;
        }
        rule.when
            .as_ref()
            .is_none_or(|w| when_match_reason(w, rule.effect, principal, &discovery_eval).is_none())
    };

    // 1. Whole-service unconditional deny wins over everything.
    for file in policies {
        for rule in &file.rules {
            if rule.effect != Effect::Deny {
                continue;
            }
            if !rule_base_matches(rule) {
                continue;
            }
            let denies_whole_service = rule.access.actions.is_empty()
                || rule.access.actions.iter().any(|pat| {
                    parse_action_pattern(pat).is_some_and(|(m, h, p)| {
                        (m == "*" || m == "MCP")
                            && (h == "*" || wildcard_match(&h, host))
                            && matches!(p.as_deref(), None | Some("/*") | Some("*"))
                    })
                });
            if denies_whole_service {
                return false;
            }
        }
    }

    // 2. Otherwise require at least one allow / require_approval rule for this host.
    for file in policies {
        for rule in &file.rules {
            if !matches!(rule.effect, Effect::Allow | Effect::RequireApproval) {
                continue;
            }
            if !upstream_allowed(&rule.access.upstreams, host, port) {
                continue;
            }
            if !rule.access.actions.is_empty() {
                let any_mcp_for_host = rule.access.actions.iter().any(|pat| {
                    parse_action_pattern(pat).is_some_and(|(m, h, _)| {
                        (m == "*" || m == "MCP") && (h == "*" || wildcard_match(&h, host))
                    })
                });
                if !any_mcp_for_host {
                    continue;
                }
            }
            if rule_base_matches(rule) {
                return true;
            }
        }
    }
    false
}

/// Parse `"HH:MM-HH:MM"` into (start_minute, end_minute) UTC.
/// Returns `None` for anything else — lint rejects those at load.
fn parse_time_window(spec: &str) -> Option<(u32, u32)> {
    let (start, end) = spec.split_once('-')?;
    let parse_hm = |s: &str| -> Option<u32> {
        let (h, m) = s.split_once(':')?;
        let h: u32 = h.parse().ok()?;
        let m: u32 = m.parse().ok()?;
        if h > 23 || m > 59 || s.len() != 5 {
            return None;
        }
        Some(h * 60 + m)
    };
    Some((parse_hm(start)?, parse_hm(end)?))
}

fn time_window_matches(spec: &str, ts: SystemTime) -> bool {
    let Some((start, end)) = parse_time_window(spec) else {
        return false;
    };
    let dt: time::OffsetDateTime = ts.into();
    let now_min = u32::from(dt.hour()) * 60 + u32::from(dt.minute());
    if start <= end {
        now_min >= start && now_min < end
    } else {
        // Overnight window, e.g. "22:00-06:00".
        now_min >= start || now_min < end
    }
}

/// Glob match supporting `*` (any sequence) and `?` (single char).
/// No regex — per POLICY.md, patterns stay auditable.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (usize::MAX, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if star_p != usize::MAX {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basic() {
        assert!(wildcard_match(
            "aws-sm/prod/db/*",
            "aws-sm/prod/db/password"
        ));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("worker-*", "worker-42"));
        assert!(!wildcard_match("aws-sm/prod/db/*", "aws-sm/dev/db/x"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("abc", "abd"));
    }

    #[test]
    fn deny_beats_allow() {
        let yaml = r#"
policyVersion: 1
name: test
rules:
  - name: allow-all
    effect: allow
    access:
      secrets: ["*"]
      operations: ["read"]
  - name: deny-one
    effect: deny
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
"#;
        let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
        let p = Principal {
            id: "w1".into(),
            principal_type: PrincipalType::Workload,
            attributes: Default::default(),
        };
        let r = SecretRef::parse("aws-sm/prod/db/x").unwrap();
        let d = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Inject),
            &EvalContext::now(),
        );
        assert_eq!(d.kind, DecisionKind::Deny);
        assert_eq!(d.matched_rule.as_deref(), Some("deny-one"));
    }

    #[test]
    fn default_deny() {
        let files = vec![PolicyFile {
            policy_version: 1,
            name: "empty".into(),
            imports: vec![],
            globals: Default::default(),
            principals: vec![],
            rules: vec![],
            egress: None,
        }];
        let p = Principal {
            id: "w1".into(),
            principal_type: PrincipalType::Workload,
            attributes: Default::default(),
        };
        let r = SecretRef::parse("aws-sm/x").unwrap();
        let d = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Inject),
            &EvalContext::now(),
        );
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    fn principal_with(attrs: &[(&str, &str)]) -> Principal {
        Principal {
            id: "w1".into(),
            principal_type: PrincipalType::Workload,
            attributes: attrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn eval_yaml(yaml: &str) -> Vec<PolicyFile> {
        vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()]
    }

    #[test]
    fn delivery_mode_enforced() {
        // Rule allows inject only; proxy request must not match.
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: inject-only
    effect: allow
    access:
      secrets: ["vault/*"]
      operations: ["read"]
      delivery: ["inject"]
"#,
        );
        let p = principal_with(&[]);
        let r = SecretRef::parse("vault/secret/data/x").unwrap();
        let allow = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Inject),
            &EvalContext::now(),
        );
        assert_eq!(allow.kind, DecisionKind::Allow);
        let proxy = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext::now(),
        );
        assert_eq!(proxy.kind, DecisionKind::Deny);
        // List ops carry no delivery — delivery-restricted rules don't apply.
        let list = evaluate(&files, &p, &r, Operation::List, None, &EvalContext::now());
        assert_eq!(list.kind, DecisionKind::Deny); // no list rule at all
    }

    #[test]
    fn env_attribute_match() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: dev-only
    effect: allow
    when:
      env: dev
    access:
      secrets: ["*"]
      operations: ["read"]
"#,
        );
        let r = SecretRef::parse("aws-sm/x").unwrap();
        let dev = principal_with(&[("env", "dev")]);
        let prod = principal_with(&[("env", "prod")]);
        assert_eq!(
            evaluate(&files, &dev, &r, Operation::Read, None, &EvalContext::now()).kind,
            DecisionKind::Allow
        );
        assert_eq!(
            evaluate(
                &files,
                &prod,
                &r,
                Operation::Read,
                None,
                &EvalContext::now()
            )
            .kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn source_cidr_match() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: office-only
    effect: allow
    when:
      source_cidr: ["10.0.0.0/8"]
    access:
      secrets: ["*"]
      operations: ["read"]
"#,
        );
        let r = SecretRef::parse("aws-sm/x").unwrap();
        let p = principal_with(&[]);
        let inside = EvalContext::at(SystemTime::now(), Some("10.1.2.3".parse().unwrap()));
        let outside = EvalContext::at(SystemTime::now(), Some("8.8.8.8".parse().unwrap()));
        let unknown = EvalContext::now();
        assert_eq!(
            evaluate(&files, &p, &r, Operation::Read, None, &inside).kind,
            DecisionKind::Allow
        );
        assert_eq!(
            evaluate(&files, &p, &r, Operation::Read, None, &outside).kind,
            DecisionKind::Deny
        );
        // No source IP → CIDR clause can't match (fail-closed).
        assert_eq!(
            evaluate(&files, &p, &r, Operation::Read, None, &unknown).kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn time_window_match() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: business-hours
    effect: allow
    when:
      time: "09:00-17:00"
    access:
      secrets: ["*"]
      operations: ["read"]
"#,
        );
        let r = SecretRef::parse("aws-sm/x").unwrap();
        let p = principal_with(&[]);
        // 2026-01-05 is a Monday; build timestamps at 10:00 and 23:00 UTC.
        let at = |h: u8, m: u8| {
            time::OffsetDateTime::parse(
                &format!("2026-01-05T{h:02}:{m:02}:00Z"),
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
            .into()
        };
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                None,
                &EvalContext::at(at(10, 0), None)
            )
            .kind,
            DecisionKind::Allow
        );
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                None,
                &EvalContext::at(at(23, 0), None)
            )
            .kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn overnight_window_wraps() {
        assert!(time_window_matches("22:00-06:00", {
            time::OffsetDateTime::parse(
                "2026-01-05T23:30:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
            .into()
        }));
        assert!(time_window_matches("22:00-06:00", {
            time::OffsetDateTime::parse(
                "2026-01-05T03:00:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
            .into()
        }));
        assert!(!time_window_matches("22:00-06:00", {
            time::OffsetDateTime::parse(
                "2026-01-05T12:00:00Z",
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
            .into()
        }));
        assert_eq!(parse_time_window("9am-5pm"), None);
        assert_eq!(parse_time_window("25:00-26:00"), None);
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration_secs("90s"), Some(90));
        assert_eq!(parse_duration_secs("30m"), Some(1800));
        assert_eq!(parse_duration_secs("1h"), Some(3600));
        assert_eq!(parse_duration_secs("1h30m"), Some(5400));
        assert_eq!(parse_duration_secs("2d"), Some(172_800));
        assert_eq!(parse_duration_secs("1h30"), None); // trailing digits
        assert_eq!(parse_duration_secs(""), None);
        assert_eq!(parse_duration_secs("1x"), None);
        assert_eq!(parse_duration_secs("h"), None);
    }

    #[test]
    fn upstream_allowlist_matching() {
        let list = vec!["api.example.com".to_string(), "*.internal".to_string()];
        assert!(upstream_allowed(&list, "api.example.com", 443));
        assert!(upstream_allowed(&list, "db.internal", 5432));
        assert!(!upstream_allowed(&list, "evil.com", 443));
        // Empty allowlist = unrestricted.
        assert!(upstream_allowed(&[], "anything.example", 1));
        // host:port patterns work too.
        let ported = vec!["api.example.com:8443".to_string()];
        assert!(upstream_allowed(&ported, "api.example.com", 8443));
        assert!(!upstream_allowed(&ported, "api.example.com", 443));
    }

    #[test]
    fn governing_upstreams_follows_matched_rule() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: proxy-allow
    effect: allow
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["api.example.com"]
"#,
        );
        let p = principal_with(&[]);
        let r = SecretRef::parse("aws-sm/prod/key").unwrap();
        let ups = governing_upstreams(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext::now(),
            Effect::Allow,
        )
        .unwrap();
        assert_eq!(ups, &["api.example.com".to_string()]);
        // Inject delivery doesn't match this rule → no allow rule.
        assert!(governing_upstreams(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Inject),
            &EvalContext::now(),
            Effect::Allow,
        )
        .is_none());
    }

    #[test]
    fn explain_traces_every_rule_with_reasons() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: workload-static
    effect: allow
    when:
      principal:
        type: workload
    access:
      secrets: ["static/*"]
      operations: ["read"]
      delivery: ["inject"]
  - name: agent-approval
    effect: require_approval
    when:
      principal:
        type: agent
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      approvers: ["role:lead"]
      min_approvals: 1
"#,
        );
        let agent = Principal {
            id: "agent:ci".into(),
            principal_type: PrincipalType::Agent,
            attributes: Default::default(),
        };
        let r = SecretRef::parse("aws-sm/prod/key").unwrap();
        let (decision, trace) = explain(
            &files,
            &agent,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext::now(),
        );
        assert_eq!(decision.kind, DecisionKind::RequireApproval);
        assert_eq!(trace.len(), 2);
        assert!(!trace[0].matched);
        assert!(trace[0].reason.contains("no secret pattern"));
        assert!(trace[1].matched);
        assert_eq!(trace[1].reason, "matched");
        assert_eq!(trace[1].effect, "require_approval");

        // Same inputs through evaluate() must agree.
        let direct = evaluate(
            &files,
            &agent,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext::now(),
        );
        assert_eq!(direct.kind, decision.kind);
    }

    #[test]
    fn action_patterns_match_method_host_path() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: stripe-reads
    effect: allow
    access:
      secrets: ["aws-sm/prod/stripe-key"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["GET api.stripe.com/v1/customers/*"]
"#,
        );
        let p = principal_with(&[]);
        let r = SecretRef::parse("aws-sm/prod/stripe-key").unwrap();
        let ctx = |method: &str, path: &str| {
            EvalContext::now().with_action(Action {
                method: method.into(),
                host: "api.stripe.com".into(),
                path: path.into(),
            })
        };
        let allow = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &ctx("GET", "/v1/customers/cus_123"),
        );
        assert_eq!(allow.kind, DecisionKind::Allow);
        // POST to the same path doesn't match the GET-only rule.
        let post = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &ctx("POST", "/v1/customers"),
        );
        assert_eq!(post.kind, DecisionKind::Deny);
        // Different host doesn't match.
        let other = EvalContext {
            action: Some(Action {
                method: "GET".into(),
                host: "evil.example.com".into(),
                path: "/v1/customers".into(),
            }),
            ..ctx("GET", "/v1/customers")
        };
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                Some(Delivery::Proxy),
                &other
            )
            .kind,
            DecisionKind::Deny
        );
        // No action context → action-restricted rules can't match.
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                Some(Delivery::Proxy),
                &EvalContext::now()
            )
            .kind,
            DecisionKind::Deny
        );
    }

    #[test]
    fn action_deny_wins_and_wildcard_target() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: allow-reads
    effect: allow
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["GET api.stripe.com/*"]
  - name: block-deletes
    effect: deny
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["DELETE *"]
"#,
        );
        let p = principal_with(&[]);
        let r = SecretRef::parse("aws-sm/prod/key").unwrap();
        let ctx = |method: &str, host: &str, path: &str| {
            EvalContext::now().with_action(Action {
                method: method.into(),
                host: host.into(),
                path: path.into(),
            })
        };
        // DELETE anywhere is denied even though an allow rule exists.
        let d = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &ctx("DELETE", "api.stripe.com", "/v1/charges/ch_1"),
        );
        assert_eq!(d.kind, DecisionKind::Deny);
        assert_eq!(d.matched_rule.as_deref(), Some("block-deletes"));
        // GET on a different host: allow rule's action doesn't match → deny.
        let d = evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &ctx("GET", "other.example.com", "/x"),
        );
        assert_eq!(d.kind, DecisionKind::Deny);
    }

    #[test]
    fn action_pattern_parsing() {
        assert_eq!(
            parse_action_pattern("GET api.stripe.com/v1/customers/*"),
            Some((
                "GET".to_string(),
                "api.stripe.com".to_string(),
                Some("/v1/customers/*".to_string())
            ))
        );
        assert_eq!(
            parse_action_pattern("DELETE *"),
            Some(("DELETE".to_string(), "*".to_string(), None))
        );
        assert_eq!(
            parse_action_pattern("* internal.example.com"),
            Some(("*".to_string(), "internal.example.com".to_string(), None))
        );
        assert_eq!(parse_action_pattern("GET"), None);
        assert_eq!(parse_action_pattern("GET "), None);
        assert_eq!(
            parse_action("POST api.stripe.com/v1/refunds"),
            Some(Action {
                method: "POST".into(),
                host: "api.stripe.com".into(),
                path: "/v1/refunds".into(),
            })
        );
    }

    #[test]
    fn canonicalize_action_path_rejects_traversal_and_smuggling() {
        assert_eq!(canonicalize_action_path("/").unwrap(), "/");
        assert_eq!(canonicalize_action_path("").unwrap(), "/");
        assert_eq!(
            canonicalize_action_path("/v1//customers/cus_1/").unwrap(),
            "/v1/customers/cus_1/"
        );
        for bad in [
            "/v1/customers/../payouts",
            "/v1/customers/./payouts",
            "/v1/%2e%2e/payouts",
            "/v1/.%2E/payouts",
            "/v1/%2e/payouts",
            "/v1/a%2fb",
            "/v1/a%5cb",
            "/v1/a\\b",
            "/v1/a%00b",
            "/v1/a\nb",
            "/v1/a?x=1",
            "/v1/a#frag",
        ] {
            assert!(
                canonicalize_action_path(bad).is_err(),
                "expected traversal/smuggling path '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn lint_rejects_misplaced_approval_binding() {
        let yaml = r#"
policyVersion: 1
name: bad
rules:
  - name: allow-with-binding
    effect: allow
    access:
      secrets: ["static/*"]
      operations: ["read"]
      delivery: ["proxy"]
      approval_binding: exact_request
"#;
        let p: PolicyFile = serde_yaml::from_str(yaml).unwrap();
        let errs = lint(&[p]);
        assert!(
            errs.iter()
                .any(|e| e.contains("effect is not require_approval")),
            "expected lint error, got: {errs:?}"
        );

        let inject_only = r#"
policyVersion: 1
name: bad2
rules:
  - name: exact-on-inject
    effect: require_approval
    access:
      secrets: ["static/*"]
      operations: ["read"]
      delivery: ["inject"]
      approvers: ["role:lead"]
      approval_binding: exact_request
"#;
        let p2: PolicyFile = serde_yaml::from_str(inject_only).unwrap();
        let errs2 = lint(&[p2]);
        assert!(
            errs2.iter().any(|e| e.contains("requires proxy delivery")),
            "expected proxy delivery lint error, got: {errs2:?}"
        );
    }

    #[test]
    fn global_egress_allowlist_unions_across_files() {
        let yaml1 = r#"
policyVersion: 1
name: p1
egress:
  allow: ["api.stripe.com", "api.github.com:443"]
rules: []
"#;
        let yaml2 = r#"
policyVersion: 1
name: p2
egress:
  allow: ["*.example.com"]
rules: []
"#;
        let yaml3 = r#"
policyVersion: 1
name: p3
rules: []
"#;
        let p1: PolicyFile = serde_yaml::from_str(yaml1).unwrap();
        let p2: PolicyFile = serde_yaml::from_str(yaml2).unwrap();
        let p3: PolicyFile = serde_yaml::from_str(yaml3).unwrap();

        let p3b: PolicyFile = serde_yaml::from_str(yaml3).unwrap();
        assert_eq!(global_egress_allowlist(&[p3b]), None);
        let list = global_egress_allowlist(&[p1, p2, p3]).unwrap();
        assert!(upstream_allowed(&list, "api.stripe.com", 443));
        assert!(upstream_allowed(&list, "api.github.com", 443));
        assert!(upstream_allowed(&list, "x.example.com", 8443));
        assert!(!upstream_allowed(&list, "evil.com", 443));
    }

    #[test]
    fn quota_spec_parsing() {
        assert_eq!(parse_quota_spec("5/hour"), Some((5, 3600)));
        assert_eq!(parse_quota_spec("100/minute"), Some((100, 60)));
        assert_eq!(parse_quota_spec("30/second"), Some((30, 1)));
        assert_eq!(parse_quota_spec("10/days"), Some((10, 86400)));
        assert_eq!(parse_quota_spec("0/hour"), None);
        assert_eq!(parse_quota_spec("5"), None);
        assert_eq!(parse_quota_spec("five/hour"), None);
        assert_eq!(parse_quota_spec("5/fortnight"), None);
    }

    #[test]
    fn action_quota_resolves_on_decision() {
        let files = eval_yaml(
            r#"
policyVersion: 1
name: t
rules:
  - name: refund-rule
    effect: allow
    access:
      secrets: ["aws-sm/prod/stripe-key"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["POST api.stripe.com/v1/refunds"]
      action_quotas:
        "POST api.stripe.com/v1/refunds": "5/hour"
        "* *": "1000/day"
"#,
        );
        let p = principal_with(&[]);
        let r = SecretRef::parse("aws-sm/prod/stripe-key").unwrap();
        let ctx = EvalContext::now().with_action(Action {
            method: "POST".into(),
            host: "api.stripe.com".into(),
            path: "/v1/refunds".into(),
        });
        let d = evaluate(&files, &p, &r, Operation::Read, Some(Delivery::Proxy), &ctx);
        assert_eq!(d.kind, DecisionKind::Allow);
        let q = d.action_quota.expect("quota should resolve");
        // Most specific pattern wins: the targeted refund quota (33
        // chars) beats the catch-all "* *" (3 chars).
        assert_eq!(q.pattern, "POST api.stripe.com/v1/refunds");
        assert_eq!((q.max, q.window_secs), (5, 3600));
    }

    #[test]
    fn action_quota_lint_rejects_bad_specs() {
        let yaml = r#"
policyVersion: 1
name: t
rules:
  - name: bad-quota
    effect: allow
    access:
      secrets: ["*"]
      operations: ["read"]
      action_quotas:
        "badpattern": "5/hour"
        "GET *": "bogus"
"#;
        let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
        let errs = lint(&files);
        assert!(
            errs.iter().any(|e| e.contains("action_quotas key")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("action_quotas spec")),
            "{errs:?}"
        );
    }

    #[test]
    fn mcp_action_patterns_normalize_shorthand_and_preserve_namespaces() {
        assert_eq!(
            parse_action_pattern("MCP mcp.stripe.internal/refund_charge"),
            Some((
                "MCP".into(),
                "mcp.stripe.internal".into(),
                Some("/tools/refund_charge".into()),
            ))
        );
        assert_eq!(
            parse_action_pattern("MCP mcp.stripe.internal/tools/delete_*"),
            Some((
                "MCP".into(),
                "mcp.stripe.internal".into(),
                Some("/tools/delete_*".into()),
            ))
        );
        assert_eq!(
            parse_action_pattern("MCP mcp.stripe.internal/resources/db://prod/*"),
            Some((
                "MCP".into(),
                "mcp.stripe.internal".into(),
                Some("/resources/db://prod/*".into()),
            ))
        );
        assert_eq!(
            parse_action_pattern("MCP mcp.stripe.internal/prompts/*"),
            Some((
                "MCP".into(),
                "mcp.stripe.internal".into(),
                Some("/prompts/*".into()),
            ))
        );
        assert_eq!(
            parse_action_pattern("MCP mcp.stripe.internal/*"),
            Some((
                "MCP".into(),
                "mcp.stripe.internal".into(),
                Some("/*".into()),
            ))
        );
        assert_eq!(
            parse_action("MCP mcp.stripe.internal/resources/db://prod/users"),
            Some(Action {
                method: "MCP".into(),
                host: "mcp.stripe.internal".into(),
                path: "/resources/db://prod/users".into(),
            })
        );
    }

    #[test]
    fn when_body_predicates_and_mcp_discovery_visibility() {
        let yaml = r#"
policyVersion: 1
name: stripe-mcp
rules:
  - name: deny-destructive
    effect: deny
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/delete_*"]
  - name: deny-huge-refund
    effect: deny
    when:
      body:
        args.amount: { gt: 100000 }
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/refund_charge"]
  - name: approve-medium-refund
    effect: require_approval
    when:
      body:
        args.amount: { gt: 10000, lte: 100000 }
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/refund_charge"]
      approvers: ["role:finance"]
      min_approvals: 1
      approval_binding: exact_request
  - name: allow-small-refund
    effect: allow
    when:
      body:
        args.amount: { lte: 10000 }
        args.currency: { in: ["usd", "eur"] }
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/refund_charge"]
"#;
        let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
        assert!(lint(&files).is_empty());

        let p = principal_with(&[]);
        let r = SecretRef::parse("aws-sm/prod/stripe-mcp").unwrap();
        let refund_action = Action {
            method: "MCP".into(),
            host: "mcp.stripe.internal".into(),
            path: "/tools/refund_charge".into(),
        };
        let delete_action = Action {
            method: "MCP".into(),
            host: "mcp.stripe.internal".into(),
            path: "/tools/delete_customer".into(),
        };

        // Small refund → Allow
        let small = EvalContext::now()
            .with_action(refund_action.clone())
            .with_body(serde_json::json!({ "args": { "amount": 5000, "currency": "usd" } }));
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                Some(Delivery::Proxy),
                &small
            )
            .kind,
            DecisionKind::Allow
        );

        // Medium refund → RequireApproval
        let medium = EvalContext::now()
            .with_action(refund_action.clone())
            .with_body(serde_json::json!({ "args": { "amount": 25000, "currency": "usd" } }));
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                Some(Delivery::Proxy),
                &medium
            )
            .kind,
            DecisionKind::RequireApproval
        );

        // Huge refund → Deny
        let huge = EvalContext::now()
            .with_action(refund_action.clone())
            .with_body(serde_json::json!({ "args": { "amount": 500000, "currency": "usd" } }));
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                Some(Delivery::Proxy),
                &huge
            )
            .kind,
            DecisionKind::Deny
        );

        // Missing body fails closed
        let no_body = EvalContext::now().with_action(refund_action.clone());
        assert_eq!(
            evaluate(
                &files,
                &p,
                &r,
                Operation::Read,
                Some(Delivery::Proxy),
                &no_body
            )
            .kind,
            DecisionKind::Deny
        );

        // Discovery visibility: `refund_charge` stays visible (even though a
        // conditional `deny-huge-refund` exists!), while unconditionally denied
        // `delete_customer` is hidden.
        assert!(is_mcp_target_visible(
            &files,
            &p,
            &r,
            refund_action,
            &EvalContext::now()
        ));
        assert!(!is_mcp_target_visible(
            &files,
            &p,
            &r,
            delete_action,
            &EvalContext::now()
        ));
        assert!(has_mcp_service_access(
            &files,
            &p,
            &r,
            "mcp.stripe.internal",
            443,
            &EvalContext::now()
        ));
    }

    #[test]
    fn has_mcp_service_access_respects_whole_service_deny() {
        let yaml = r#"
policyVersion: 1
name: blocked
rules:
  - name: allow-all
    effect: allow
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/*"]
  - name: deny-all-on-service
    effect: deny
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP *"]
"#;
        let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
        let p = principal_with(&[]);
        let r = SecretRef::parse("aws-sm/prod/stripe-mcp").unwrap();
        assert!(!has_mcp_service_access(
            &files,
            &p,
            &r,
            "mcp.stripe.internal",
            443,
            &EvalContext::now()
        ));
    }
}
