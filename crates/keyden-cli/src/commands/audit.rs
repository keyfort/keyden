//! Audit log queries and verification.

use crate::cli::AuditCmd;
use crate::client::{urlencode, BrokerClient};
use crate::output;
use serde_json::Value;

pub(crate) async fn audit(url: Option<&str>, a: AuditCmd) -> anyhow::Result<()> {
    match a {
        AuditCmd::Verify { path } => {
            let path = match path {
                Some(p) => p,
                None => super::home()?.audit_log(),
            };
            let n =
                keyden_core::audit_log::verify_file(&path).map_err(|e| anyhow::anyhow!("{}", e))?;
            output::done(format!("The audit log is intact: {n} entries"));
            Ok(())
        }
        AuditCmd::Query {
            since,
            event,
            principal,
            decision,
            all,
            outcome,
            secret,
            limit,
        } => {
            let client = BrokerClient::operator(url)?;
            let mut qs = vec![format!("limit={limit}")];
            if let Some(s) = &since {
                qs.push(format!("since={}", urlencode(s)));
            }
            if let Some(e) = &event {
                qs.push(format!("event={}", urlencode(e)));
            }
            if let Some(p) = &principal {
                qs.push(format!("principal_id={}", urlencode(p)));
            }
            if let Some(d) = &decision {
                qs.push(format!("decision={}", urlencode(d)));
            }
            if let Some(o) = &outcome {
                qs.push(format!("outcome={}", urlencode(o)));
            }
            if let Some(s) = &secret {
                qs.push(format!("secret_ref={}", urlencode(s)));
            }
            // Someone who names an event, or asks for open calls, wants it.
            if !all && event.is_none() && outcome.as_deref() != Some("open") {
                qs.push(format!("exclude_event={HIDDEN}"));
            }
            let resp = client
                .get(&format!("/admin/v1/audit?{}", qs.join("&")))
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if let Some(n) = resp["unreadable_entries"].as_u64().filter(|n| *n > 0) {
                output::note(format!(
                    "{n} damaged entries could not be searched; run `keyden audit verify`"
                ));
            }
            if data.is_empty() {
                println!("No matching entries.");
                return Ok(());
            }
            let rows: Vec<Vec<String>> = data
                .iter()
                .map(|ev| {
                    vec![
                        short_time(ev["ts"].as_str().unwrap_or("?")),
                        ev["event"].as_str().unwrap_or("?").to_string(),
                        decision_of(ev).to_string(),
                        ev["principal_id"].as_str().unwrap_or("-").to_string(),
                        details(ev),
                    ]
                })
                .collect();
            output::table(
                &["time (UTC)", "event", "decision", "caller", "details"],
                &rows,
            );
            if resp["has_more"].as_bool() == Some(true) {
                output::note(format!(
                    "these are the newest {}; see more with --limit, or narrow it with --since",
                    data.len()
                ));
            }
            Ok(())
        }
        AuditCmd::VerifyRemote => {
            let client = BrokerClient::operator(url)?;
            let resp = client.get("/admin/v1/audit/verify").await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            if resp["valid"].as_bool() == Some(true) {
                output::done(format!(
                    "The audit log is intact: {} entries",
                    resp["events"].as_u64().unwrap_or(0)
                ));
                Ok(())
            } else {
                anyhow::bail!(
                    "audit chain BROKEN: {}",
                    resp["error"].as_str().unwrap_or("unknown")
                )
            }
        }
    }
}

/// Entries that repeat what another entry says better.
const HIDDEN: &str = "http.request,secret.proxy.started";

/// `2026-12-28 03:48:23` from an RFC 3339 time in UTC.
fn short_time(ts: &str) -> String {
    ts.get(..19).unwrap_or(ts).replace('T', " ")
}

/// Keyden 0.1.0 kept the decision about a refused call in `extra`.
fn decision_of(ev: &Value) -> &str {
    match (ev["decision"].as_str(), ev["extra"]["decision"].as_str()) {
        (Some(d), _) => d,
        (None, Some("Allow")) => "allow",
        (None, Some("Deny")) => "deny",
        (None, Some("RequireApproval")) => "require_approval",
        (None, Some(other)) => other,
        (None, None) => "-",
    }
}

/// What an entry is about: `POST stripe/v1/refunds  200`, why a call was
/// refused, or else the secret or session.
fn details(ev: &Value) -> String {
    let extra = |name: &str| ev["extra"][name].as_str();
    let mut parts = Vec::new();
    if let (Some(method), Some(path)) = (extra("method"), extra("path")) {
        let service = extra("service").unwrap_or("");
        parts.push(format!("{method} {service}{path}"));
    } else if let Some(tool) = extra("mcp_tool") {
        let service = extra("service").unwrap_or("");
        parts.push(format!(
            "MCP {service}/{tool}  the tool's definition changed"
        ));
    } else if let Some(about) = ev["secret_ref"]
        .as_str()
        .or_else(|| extra("secret_ref"))
        .or_else(|| extra("label"))
        .or_else(|| extra("session_id"))
    {
        parts.push(about.to_string());
    }
    // The same short id that `keyden approvals` shows.
    let approval = ev["approval_id"].as_str().or_else(|| extra("approval_id"));
    if let Some(id) = approval.filter(|_| ev["event"] != "secret.proxy") {
        let short = id.get(id.len().saturating_sub(8)..).unwrap_or(id);
        parts.push(format!("request {short}"));
    }
    match (extra("outcome"), extra("status")) {
        (Some("unknown"), _) => parts.push("outcome unknown".into()),
        (Some("not_sent"), _) => parts.push("not sent".into()),
        (_, Some(status)) => parts.push(status.to_string()),
        _ => {}
    }
    // The decision column says that it was held; no need to say it twice.
    if decision_of(ev) == "deny" {
        parts.extend(extra("reason").map(str::to_string));
    }
    parts.join("  ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_refused_call_says_what_and_why() {
        let ev = json!({
            "decision": "deny",
            "secret_ref": "keychain/stripe",
            "extra": {
                "service": "stripe", "method": "DELETE", "path": "/v1/customers/cus_1",
                "reason": "denied by rule 'stripe-deletes'",
            },
        });
        assert_eq!(
            details(&ev),
            "DELETE stripe/v1/customers/cus_1  denied by rule 'stripe-deletes'"
        );
    }

    #[test]
    fn entries_from_0_1_0_read_like_new_ones() {
        let ev = json!({
            "decision": null,
            "secret_ref": null,
            "extra": { "decision": "Deny", "secret_ref": "keychain/stripe" },
        });
        assert_eq!(decision_of(&ev), "deny");
        assert_eq!(details(&ev), "keychain/stripe");
    }

    #[test]
    fn approvals_and_changed_tools_are_named() {
        let ev = json!({
            "event": "approval.decided",
            "extra": { "approval_id": "01a2bad0-addc-731e-a9fc-4ad6b8a57749" },
        });
        assert_eq!(details(&ev), "request b8a57749");
        let ev = json!({
            "event": "mcp.schema_drift",
            "decision": "deny",
            "secret_ref": "static/x",
            "extra": { "service": "tools", "mcp_tool": "search" },
        });
        assert_eq!(
            details(&ev),
            "MCP tools/search  the tool's definition changed"
        );
    }

    #[test]
    fn times_are_short_and_odd_ones_are_kept() {
        assert_eq!(
            short_time("2026-12-28T03:48:23.492188Z"),
            "2026-12-28 03:48:23"
        );
        assert_eq!(short_time("?"), "?");
    }
}
