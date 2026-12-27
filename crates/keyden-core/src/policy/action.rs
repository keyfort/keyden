//! Matching and normalizing requests: methods, hosts, paths, and quotas.

use super::*;
use std::collections::BTreeMap;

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
pub(super) fn action_pattern_matches(pattern: &str, action: &Action) -> bool {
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
pub(super) fn lower_target(pattern: &str) -> String {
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
pub(super) fn quota_pattern_specificity(pattern: &str) -> (usize, bool, bool, usize, &str) {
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
pub(super) fn action_quota_for(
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
pub(super) fn decode_unreserved(raw: &str) -> Result<String, &'static str> {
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
