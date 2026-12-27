//! Reading policy files and checking them for mistakes.

use super::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("failed to parse policy file {0}: {1}")]
    Parse(PathBuf, serde_yaml::Error),
}

/// Recursively load every `*.yaml` / `*.yml` under `dir`. A file or directory
/// that cannot be read is an error. `import` is not supported and lint
/// rejects it.
pub fn load_policies(dir: &Path) -> Result<Vec<PolicyFile>, PolicyError> {
    Ok(load_policy_files(dir)?
        .into_iter()
        .map(|(_, p)| p)
        .collect())
}

/// Like [`load_policies`], keeping the path each policy came from.
pub fn load_policy_files(dir: &Path) -> Result<Vec<(std::path::PathBuf, PolicyFile)>, PolicyError> {
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).sort_by_file_name() {
        // Skipping what cannot be read would drop the deny rules in it.
        let entry = entry.map_err(|e| {
            let path = e.path().unwrap_or(dir).to_path_buf();
            // The outer error repeats the path.
            let cause = match e.io_error() {
                Some(io) => std::io::Error::from(io.kind()),
                None => e.into(),
            };
            PolicyError::Io(path, cause)
        })?;
        let path = entry.path();
        let is_yaml = path
            .extension()
            .map(|e| e == "yaml" || e == "yml")
            .unwrap_or(false);
        // A broken link is not a directory, so reading it fails below.
        if !is_yaml || path.is_dir() {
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
        if !p.principals.is_empty() {
            errors.push(format!(
                "policy '{}': 'principals' does not limit a policy; \
                 set when.principal on each rule",
                p.name
            ));
        }
        let mut names = BTreeSet::new();
        for rule in &p.rules {
            if !names.insert(rule.name.as_str()) {
                errors.push(format!(
                    "policy '{}': two rules are named '{}'",
                    p.name, rule.name
                ));
            }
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
