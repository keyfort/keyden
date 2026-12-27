//! Deciding a request, and explaining the decision.

use super::*;
use keyden_types::{Operation, Principal, SecretRef};
use std::time::SystemTime;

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

pub(super) fn find_match<'a>(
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

pub(super) fn rule_matches(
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
pub(super) fn rule_match_reason(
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
pub(super) fn when_match_reason(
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
pub(super) fn parse_time_window(spec: &str) -> Option<(u32, u32)> {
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

pub(super) fn time_window_matches(spec: &str, ts: SystemTime) -> bool {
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
