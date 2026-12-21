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
}

// ---------- Evaluation context ----------

/// Transport metadata a policy `when` clause can match on.
/// Everything here comes from the request, never from the caller —
/// a principal cannot forge its own source IP or request time.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext {
    /// Client IP for `when.source_cidr`.
    pub source_ip: Option<IpAddr>,
    /// Request time for `when.time`.
    pub timestamp: SystemTime,
}

impl EvalContext {
    /// Current time, no source IP — CLI/tests.
    #[must_use]
    pub fn now() -> Self {
        Self {
            source_ip: None,
            timestamp: SystemTime::now(),
        }
    }

    /// Fixed context for deterministic `policy test` runs.
    #[must_use]
    pub fn at(timestamp: SystemTime, source_ip: Option<IpAddr>) -> Self {
        Self {
            source_ip,
            timestamp,
        }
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
}

impl Decision {
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            kind: DecisionKind::Deny,
            reason: reason.into(),
            matched_rule: None,
            policy_file: None,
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

/// Recursively load every `*.yaml` / `*.yml` under `dir`.
/// `import` resolution is a TODO (sprint 2) — files are loaded flat for now.
pub fn load_policies(dir: &Path) -> Result<Vec<PolicyFile>, PolicyError> {
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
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
        files.push(parsed);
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

    // `when` clause (optional)
    match &rule.when {
        None => None,
        Some(w) => when_match_reason(w, principal, eval),
    }
}

/// `None` when the `when` clause passes; `Some(reason)` for the first
/// failing condition.
fn when_match_reason(w: &WhenClause, principal: &Principal, eval: &EvalContext) -> Option<String> {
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
    None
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
}
