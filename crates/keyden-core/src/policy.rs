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
use std::path::{Path, PathBuf};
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
                if !w.source_cidr.is_empty() {
                    errors.push(format!(
                        "policy '{}': rule '{}' uses when.source_cidr — not yet enforced",
                        p.name, rule.name
                    ));
                }
                if w.time.is_some() {
                    errors.push(format!(
                        "policy '{}': rule '{}' uses when.time — not yet enforced",
                        p.name, rule.name
                    ));
                }
                if w.env.is_some() {
                    errors.push(format!(
                        "policy '{}': rule '{}' uses when.env — not yet enforced",
                        p.name, rule.name
                    ));
                }
            }
            if !rule.access.delivery.is_empty() {
                for d in &rule.access.delivery {
                    if !["inject", "proxy"].contains(&d.as_str()) {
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
pub fn evaluate(
    policies: &[PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
) -> Decision {
    // 1. Deny rules win over everything.
    if let Some((file, rule)) = find_match(policies, principal, secret_ref, operation, Effect::Deny)
    {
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
    if let Some((file, rule)) =
        find_match(policies, principal, secret_ref, operation, Effect::Allow)
    {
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

fn find_match<'a>(
    policies: &'a [PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    effect: Effect,
) -> Option<(&'a PolicyFile, &'a Rule)> {
    for file in policies {
        for rule in &file.rules {
            if rule.effect != effect {
                continue;
            }
            if rule_matches(rule, principal, secret_ref, operation) {
                return Some((file, rule));
            }
        }
    }
    None
}

fn rule_matches(rule: &Rule, principal: &Principal, secret_ref: &SecretRef, op: Operation) -> bool {
    // Secret + operation match
    let full = secret_ref.as_full();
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
        .any(|o| o == "*" || Operation::parse(o) == Some(op));
    if !op_ok {
        return false;
    }

    // `when` clause (optional)
    match &rule.when {
        None => true,
        Some(w) => when_matches(w, principal),
    }
}

fn when_matches(w: &WhenClause, principal: &Principal) -> bool {
    if let Some(wp) = &w.principal {
        if let Some(t) = wp.principal_type {
            if principal.principal_type != t {
                return false;
            }
        }
        for (key, allowed) in &wp.attributes {
            match principal.attributes.get(key) {
                Some(v) if allowed.iter().any(|pat| wildcard_match(pat, v)) => {}
                _ => return false,
            }
        }
    }
    // source_cidr, time, env matching is Phase 1.5+ (needs request context).
    true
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
        let d = evaluate(&files, &p, &r, Operation::Read);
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
        let d = evaluate(&files, &p, &r, Operation::Read);
        assert_eq!(d.kind, DecisionKind::Deny);
    }
}
