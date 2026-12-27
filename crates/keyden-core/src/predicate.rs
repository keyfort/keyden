//! Typed, fail-closed JSON payload predicates (`when.body`).
//!
//! Designed for deterministic, `O(n)`, ReDoS-free evaluation over parsed
//! JSON request bodies (REST `/p/{service}/*`) and MCP tool/prompt/resource
//! parameters (`args.<path>` → `params.arguments.<path>`).
//!
//! Security invariants:
//! - **Fail closed in both directions**: a body that cannot be read, or a
//!   field of the wrong type, never satisfies an `allow` rule and always
//!   satisfies a `deny` or `require_approval` rule (see [`Verdict`]).
//! - **Strict typing**: no implicit string↔number or bool↔number coercion
//!   (`"100"` never satisfies `{ lte: 10000 }`).
//! - **Bounded**: max path depth (16), max `in`/`not_in` list size (256),
//!   finite numbers only (`NaN`/`Infinity` rejected by `validate`), and
//!   linear-time glob matching via `policy::wildcard_match` (zero regex).

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Maximum dot-separated segments allowed in a `when.body` field path.
pub const MAX_PATH_DEPTH: usize = 16;
/// Maximum number of elements allowed in an `in` or `not_in` predicate list.
pub const MAX_IN_LIST_LEN: usize = 256;

/// Typed predicate over a single JSON field path.
///
/// Multiple operators on the same field are AND-ed together (e.g.
/// `{ exists: true, gte: 1, lte: 10000 }`). An empty predicate `{}` is
/// rejected at policy lint time and fails closed at evaluation time.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    #[serde(default)]
    pub eq: Option<Value>,
    #[serde(default)]
    pub ne: Option<Value>,
    #[serde(default)]
    pub lt: Option<f64>,
    #[serde(default)]
    pub lte: Option<f64>,
    #[serde(default)]
    pub gt: Option<f64>,
    #[serde(default)]
    pub gte: Option<f64>,
    #[serde(default, rename = "in")]
    pub in_set: Option<Vec<Value>>,
    #[serde(default)]
    pub not_in: Option<Vec<Value>>,
    /// Glob pattern (`*` / `?`) matched against a JSON string value.
    #[serde(default)]
    pub matches: Option<String>,
    /// Require the field to exist (`true`, non-null) or be absent/null (`false`).
    #[serde(default)]
    pub exists: Option<bool>,
    /// Maximum length for a JSON string (Unicode scalar count) or JSON array.
    #[serde(default)]
    pub max_len: Option<usize>,
}

impl Predicate {
    /// True if no operator is set on this predicate (invalid in policy lint).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.eq.is_none()
            && self.ne.is_none()
            && self.lt.is_none()
            && self.lte.is_none()
            && self.gt.is_none()
            && self.gte.is_none()
            && self.in_set.is_none()
            && self.not_in.is_none()
            && self.matches.is_none()
            && self.exists.is_none()
            && self.max_len.is_none()
    }

    /// A present value whose type an operator here cannot compare.
    fn type_is_unexpected(&self, v: &Value) -> bool {
        if v.is_null() {
            return false;
        }
        let numeric =
            self.lt.is_some() || self.lte.is_some() || self.gt.is_some() || self.gte.is_some();
        let kind = std::mem::discriminant::<Value>;
        let listed = self
            .eq
            .iter()
            .chain(self.in_set.iter().flatten())
            .collect::<Vec<_>>();
        (numeric && !v.is_number())
            || (self.matches.is_some() && !v.is_string())
            || (!listed.is_empty() && listed.iter().all(|e| kind(e) != kind(v)))
    }

    /// Static validation run by `policy::lint` at load time.
    pub fn validate(&self, path: &str) -> Vec<String> {
        let mut errs = Vec::new();
        if let Err(reason) = validate_field_path(path) {
            errs.push(format!("invalid body predicate path '{path}': {reason}"));
        }
        if self.is_empty() {
            errs.push(format!(
                "body predicate for '{path}' must specify at least one operator"
            ));
        }
        for (op, bound) in [
            ("lt", self.lt),
            ("lte", self.lte),
            ("gt", self.gt),
            ("gte", self.gte),
        ] {
            if let Some(n) = bound {
                if !n.is_finite() {
                    errs.push(format!(
                        "body predicate '{path}.{op}' must be a finite number"
                    ));
                }
            }
        }
        if let (Some(lo), Some(hi)) = (self.gte, self.lte) {
            if lo.is_finite() && hi.is_finite() && lo > hi {
                errs.push(format!(
                    "body predicate '{path}' has contradictory range gte ({lo}) > lte ({hi})"
                ));
            }
        }
        if let (Some(lo), Some(hi)) = (self.gt, self.lt) {
            if lo.is_finite() && hi.is_finite() && lo >= hi {
                errs.push(format!(
                    "body predicate '{path}' has contradictory range gt ({lo}) >= lt ({hi})"
                ));
            }
        }
        if let Some(list) = &self.in_set {
            if list.is_empty() {
                errs.push(format!("body predicate '{path}.in' must not be empty"));
            } else if list.len() > MAX_IN_LIST_LEN {
                errs.push(format!(
                    "body predicate '{path}.in' exceeds max length ({MAX_IN_LIST_LEN})"
                ));
            }
        }
        if let Some(list) = &self.not_in {
            if list.is_empty() {
                errs.push(format!("body predicate '{path}.not_in' must not be empty"));
            } else if list.len() > MAX_IN_LIST_LEN {
                errs.push(format!(
                    "body predicate '{path}.not_in' exceeds max length ({MAX_IN_LIST_LEN})"
                ));
            }
        }
        errs
    }

    /// Evaluate this predicate against an already-resolved optional field value.
    ///
    /// Returns `None` on match or `Some(reason)` describing the first failure
    /// (never embedding sensitive raw field values — only structural reasons
    /// suitable for `/admin/v1/explain` and audit traces).
    #[must_use]
    pub fn evaluate_value(&self, path: &str, value: Option<&Value>) -> Option<String> {
        if self.is_empty() {
            return Some(format!("body predicate '{path}' has no operators"));
        }

        // `exists` check first so `{ exists: false }` can succeed on absent/null fields.
        let is_present = value.is_some_and(|v| !v.is_null());
        if let Some(req_exists) = self.exists {
            if req_exists != is_present {
                return Some(if req_exists {
                    format!("body field '{path}' is missing or null")
                } else {
                    format!("body field '{path}' is present (expected absent)")
                });
            }
            if !req_exists
                && self.eq.is_none()
                && self.ne.is_none()
                && self.lt.is_none()
                && self.lte.is_none()
                && self.gt.is_none()
                && self.gte.is_none()
                && self.in_set.is_none()
                && self.not_in.is_none()
                && self.matches.is_none()
                && self.max_len.is_none()
            {
                return None;
            }
        }

        // All remaining operators require the field to be present.
        let Some(v) = value else {
            return Some(format!("body field '{path}' is missing"));
        };

        if let Some(expected) = &self.eq {
            if !json_strict_eq(v, expected) {
                return Some(format!("body field '{path}' did not equal required value"));
            }
        }
        if let Some(forbidden) = &self.ne {
            if json_strict_eq(v, forbidden) {
                return Some(format!("body field '{path}' matched forbidden value"));
            }
        }

        // Numeric comparisons (strict JSON number only — no string coercion).
        if self.lt.is_some() || self.lte.is_some() || self.gt.is_some() || self.gte.is_some() {
            let Some(num) = v.as_f64().filter(|n| n.is_finite()) else {
                return Some(format!("body field '{path}' is not a finite JSON number"));
            };
            if let Some(b) = self.lt {
                if !b.is_finite() || num.partial_cmp(&b) != Some(std::cmp::Ordering::Less) {
                    return Some(format!("body field '{path}' failed < {b}"));
                }
            }
            if let Some(b) = self.lte {
                if !b.is_finite()
                    || !matches!(
                        num.partial_cmp(&b),
                        Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                    )
                {
                    return Some(format!("body field '{path}' failed <= {b}"));
                }
            }
            if let Some(b) = self.gt {
                if !b.is_finite() || num.partial_cmp(&b) != Some(std::cmp::Ordering::Greater) {
                    return Some(format!("body field '{path}' failed > {b}"));
                }
            }
            if let Some(b) = self.gte {
                if !b.is_finite()
                    || !matches!(
                        num.partial_cmp(&b),
                        Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                    )
                {
                    return Some(format!("body field '{path}' failed >= {b}"));
                }
            }
        }

        if let Some(allowed) = &self.in_set {
            if !allowed.iter().any(|candidate| json_strict_eq(v, candidate)) {
                return Some(format!("body field '{path}' not in allowed set"));
            }
        }
        if let Some(blocked) = &self.not_in {
            if blocked.iter().any(|candidate| json_strict_eq(v, candidate)) {
                return Some(format!("body field '{path}' in disallowed set"));
            }
        }

        if let Some(pat) = &self.matches {
            let Some(s) = v.as_str() else {
                return Some(format!("body field '{path}' is not a JSON string"));
            };
            if !crate::policy::wildcard_match(pat, s) {
                return Some(format!("body field '{path}' did not match pattern '{pat}'"));
            }
        }

        if let Some(limit) = self.max_len {
            let actual = match v {
                Value::String(s) => s.chars().count(),
                Value::Array(arr) => arr.len(),
                _ => {
                    return Some(format!(
                        "body field '{path}' is not a string or array for max_len"
                    ));
                }
            };
            if actual > limit {
                return Some(format!(
                    "body field '{path}' length {actual} exceeds max_len {limit}"
                ));
            }
        }

        None
    }
}

/// The result of testing a body against a rule's predicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Match,
    NoMatch(String),
    /// The question could not be answered, for example because a field
    /// that should be a number is text. The API might convert it.
    Unknown(String),
}

/// Like [`evaluate_map`], separating "no" from "cannot tell".
#[must_use]
pub fn judge_map(predicates: &BTreeMap<String, Predicate>, body: Option<&Value>) -> Verdict {
    let Some(reason) = evaluate_map(predicates, body) else {
        return Verdict::Match;
    };
    let Some(root) = body else {
        return Verdict::NoMatch(reason);
    };
    // One field that plainly fails settles it. Otherwise a field of an
    // unexpected type leaves the answer open.
    let mut unclear = false;
    for (path, pred) in predicates {
        let value = lookup_path(root, path);
        if value.is_some_and(|v| pred.type_is_unexpected(v)) {
            unclear = true;
        } else if let Some(reason) = pred.evaluate_value(path, value) {
            return Verdict::NoMatch(reason);
        }
    }
    if unclear {
        Verdict::Unknown(reason)
    } else {
        Verdict::NoMatch(reason)
    }
}

/// Validate a dot-separated JSON field path (`a.b.c`).
pub fn validate_field_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("path must not be empty");
    }
    let mut depth = 0usize;
    for seg in path.split('.') {
        depth += 1;
        if depth > MAX_PATH_DEPTH {
            return Err("path exceeds maximum depth of 16 segments");
        }
        if seg.is_empty() {
            return Err("path contains empty segment");
        }
        if seg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("path contains control characters");
        }
    }
    Ok(())
}

/// Validate an entire `when.body` predicate map for `policy::lint`.
pub fn validate_map(predicates: &BTreeMap<String, Predicate>) -> Vec<String> {
    let mut errs = Vec::new();
    for (path, pred) in predicates {
        errs.extend(pred.validate(path));
    }
    errs
}

/// Resolve a dot-separated path inside a JSON value (`O(depth)`).
///
/// Only traverses JSON objects (and non-negative numeric array indices
/// when the current node is a `Value::Array`). Rejects paths deeper than
/// `MAX_PATH_DEPTH`.
#[must_use]
pub fn lookup_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    let mut cur = root;
    for (idx, seg) in path.split('.').enumerate() {
        if idx >= MAX_PATH_DEPTH || seg.is_empty() {
            return None;
        }
        cur = match cur {
            Value::Object(map) => map.get(seg)?,
            Value::Array(arr) => {
                let i: usize = seg.parse().ok()?;
                arr.get(i)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

/// Evaluate all `when.body` predicates against an optional parsed JSON body.
///
/// Returns `None` when every predicate passes, or `Some(reason)` on the
/// first failure. When `body` is `None` (no body or non-JSON body), every
/// non-empty predicate map fails closed.
#[must_use]
pub fn evaluate_map(
    predicates: &BTreeMap<String, Predicate>,
    body: Option<&Value>,
) -> Option<String> {
    if predicates.is_empty() {
        return None;
    }
    let Some(root) = body else {
        return Some("request has no valid JSON body for when.body predicates".to_string());
    };
    for (path, pred) in predicates {
        let field = lookup_path(root, path);
        if let Some(reason) = pred.evaluate_value(path, field) {
            return Some(reason);
        }
    }
    None
}

/// Strict JSON equality with numeric normalization (`100 == 100.0`, but
/// `"100" != 100` and `true != 1`).
fn json_strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => match (na.as_f64(), nb.as_f64()) {
            (Some(fa), Some(fb)) if fa.is_finite() && fb.is_finite() => fa == fb,
            _ => na == nb,
        },
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numeric_and_set_predicates_enforce_strict_types() {
        let yaml = r#"
args.amount:
  gte: 1
  lte: 10000
args.currency:
  in: ["usd", "eur"]
"#;
        let preds: BTreeMap<String, Predicate> = serde_yaml::from_str(yaml).unwrap();
        assert!(validate_map(&preds).is_empty());

        let ok = json!({ "args": { "amount": 5000, "currency": "usd" } });
        assert_eq!(evaluate_map(&preds, Some(&ok)), None);

        // Over limit fails
        let too_high = json!({ "args": { "amount": 10001, "currency": "usd" } });
        assert!(evaluate_map(&preds, Some(&too_high)).is_some());

        // Stringified number MUST fail (no silent coercion!)
        let coerced = json!({ "args": { "amount": "5000", "currency": "usd" } });
        assert!(evaluate_map(&preds, Some(&coerced)).is_some());

        // Currency outside allowed set fails
        let bad_ccy = json!({ "args": { "amount": 5000, "currency": "btc" } });
        assert!(evaluate_map(&preds, Some(&bad_ccy)).is_some());

        // Missing body fails closed
        assert!(evaluate_map(&preds, None).is_some());
    }

    #[test]
    fn exists_matches_not_in_and_max_len() {
        let yaml = r#"
customer.email:
  matches: "*@acme.com"
  max_len: 32
customer.tier:
  not_in: ["banned", "suspended"]
customer.override:
  exists: false
"#;
        let preds: BTreeMap<String, Predicate> = serde_yaml::from_str(yaml).unwrap();
        assert!(validate_map(&preds).is_empty());

        let ok = json!({
            "customer": { "email": "alice@acme.com", "tier": "enterprise" }
        });
        assert_eq!(evaluate_map(&preds, Some(&ok)), None);

        // Null counts as absent for `exists: false`
        let ok_null = json!({
            "customer": { "email": "alice@acme.com", "tier": "pro", "override": null }
        });
        assert_eq!(evaluate_map(&preds, Some(&ok_null)), None);

        // Present override fails `exists: false`
        let has_override = json!({
            "customer": { "email": "alice@acme.com", "tier": "pro", "override": true }
        });
        assert!(evaluate_map(&preds, Some(&has_override)).is_some());

        // Wrong domain fails glob
        let wrong_domain = json!({
            "customer": { "email": "alice@evil.com", "tier": "pro" }
        });
        assert!(evaluate_map(&preds, Some(&wrong_domain)).is_some());

        // Exceeds max_len
        let too_long = json!({
            "customer": { "email": "a_very_long_username_exceeding_cap@acme.com", "tier": "pro" }
        });
        assert!(evaluate_map(&preds, Some(&too_long)).is_some());
    }

    #[test]
    fn lint_rejects_empty_contradictory_nan_and_deep_paths() {
        let empty = Predicate::default();
        assert!(!empty.validate("amount").is_empty());

        let bad_range = Predicate {
            gte: Some(100.0),
            lte: Some(50.0),
            ..Default::default()
        };
        assert!(!bad_range.validate("amount").is_empty());

        let nan = Predicate {
            lte: Some(f64::NAN),
            ..Default::default()
        };
        assert!(!nan.validate("amount").is_empty());

        let deep_path = (0..=MAX_PATH_DEPTH)
            .map(|i| format!("k{i}"))
            .collect::<Vec<_>>()
            .join(".");
        let p = Predicate {
            exists: Some(true),
            ..Default::default()
        };
        assert!(!p.validate(&deep_path).is_empty());
    }
}
