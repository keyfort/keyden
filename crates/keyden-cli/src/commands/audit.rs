//! Audit log queries and verification.

use crate::cli::AuditCmd;
use crate::client::{urlencode, BrokerClient};
use crate::output;

pub(crate) async fn audit(url: Option<&str>, a: AuditCmd) -> anyhow::Result<()> {
    match a {
        AuditCmd::Verify { path } => {
            let path = match path {
                Some(p) => p,
                None => super::home()?.audit_log(),
            };
            let n =
                keyden_core::audit_log::verify_file(&path).map_err(|e| anyhow::anyhow!("{}", e))?;
            println!("OK — {} event(s), hash chain intact", n);
            Ok(())
        }
        AuditCmd::Query {
            since,
            event,
            principal,
            decision,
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
            if data.is_empty() {
                println!("no audit events match");
                return Ok(());
            }
            for ev in &data {
                let line = format!(
                    "{}  {:<28} {:<22} {:<10} {}",
                    ev["ts"].as_str().unwrap_or("?"),
                    ev["event"].as_str().unwrap_or("?"),
                    output::clean(ev["principal_id"].as_str().unwrap_or("-")),
                    ev["decision"].as_str().unwrap_or(""),
                    call_summary(ev),
                );
                println!("{}", line.trim_end());
            }
            if resp["has_more"].as_bool() == Some(true) {
                println!("... more events (has_more=true)");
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
                println!(
                    "OK — {} event(s), hash chain intact",
                    resp["events"].as_u64().unwrap_or(0)
                );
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

/// What a call was and how it ended: `POST api.stripe.com/v1/refunds  200`.
fn call_summary(ev: &serde_json::Value) -> String {
    let extra = |name: &str| ev["extra"][name].as_str();
    let (Some(method), Some(path)) = (extra("method"), extra("path")) else {
        return String::new();
    };
    let end = match (extra("outcome"), extra("status")) {
        (Some("unknown"), _) => "outcome unknown",
        (Some("not_sent"), _) => "not sent",
        (_, Some(status)) => status,
        _ => "",
    };
    let service = extra("service").unwrap_or("?");
    output::clean(&format!("{method} {service}{path}  {end}"))
}
