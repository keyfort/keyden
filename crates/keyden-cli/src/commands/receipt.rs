//! Offline receipt verification.

use crate::cli::ReceiptCmd;
use crate::client::BrokerClient;
use crate::output;
use keyden_core::receipt::{differences, RequestParts};
use serde_json::Value;

pub(crate) async fn receipt(url: Option<&str>, cmd: ReceiptCmd) -> anyhow::Result<()> {
    match cmd {
        ReceiptCmd::Verify {
            jws,
            jwks,
            audit_log,
            body,
            query,
            headers,
        } => {
            let json = output::json_mode();
            let raw_jws = String::from_utf8(argument(&jws)?)?;
            let raw_jws = raw_jws.trim();

            let jwks_doc: serde_json::Value = match jwks {
                Some(ref src) if src.starts_with("http://") || src.starts_with("https://") => {
                    reqwest::Client::new()
                        .get(src)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?
                }
                Some(ref path) => {
                    let text = std::fs::read_to_string(path)?;
                    serde_json::from_str(&text)?
                }
                None => {
                    BrokerClient::caller(url)?
                        .get("/.well-known/jwks.json")
                        .await?
                }
            };

            let claims = keyden_core::token::verify_receipt_with_jwks(raw_jws, &jwks_doc)
                .map_err(|e| anyhow::anyhow!("receipt verification failed: {e}"))?;
            let compared = compare(&claims, body.as_deref(), query.as_deref(), &headers)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&claims)?);
            } else {
                describe(&claims, &compared);
            }

            // ---- Optional audit-chain cross-check ----
            if let Some(log_path) = audit_log {
                use std::io::{BufRead, BufReader};
                let file = std::fs::File::open(&log_path)
                    .map_err(|e| anyhow::anyhow!("cannot open audit log {log_path}: {e}"))?;
                let mut events = Vec::new();
                for (i, line) in BufReader::new(file).lines().enumerate() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let ev: keyden_core::audit::AuditEvent = serde_json::from_str(&line)
                        .map_err(|e| anyhow::anyhow!("audit log line {}: {e}", i + 1))?;
                    events.push(ev);
                }
                match keyden_core::audit::verify_chain(&events) {
                    None => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "audit_chain": "intact",
                                    "audit_events": events.len(),
                                })
                            );
                        } else {
                            println!("  audit chain:  INTACT ({} events)", events.len());
                        }
                    }
                    Some(bad) => {
                        return Err(anyhow::anyhow!("audit chain BROKEN at event {}", bad + 1));
                    }
                }
                // The outcome is missing when the log failed after the call
                // was sent. The entry from before is there then.
                let entry = &claims["audit"];
                let want = entry["event_hash"]
                    .as_str()
                    .or(entry["started_hash"].as_str())
                    .unwrap_or("");
                let found = events.iter().find(|e| e.hash.as_deref() == Some(want));
                match found {
                    Some(ev) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "audit_event": {
                                        "event": ev.event,
                                        "request_id": ev.request_id,
                                        "principal_id": ev.principal_id,
                                        "secret_ref": ev.secret_ref,
                                        "ts": ev.ts,
                                    }
                                })
                            );
                        } else {
                            println!(
                                "  audit event:  {} (ts={}, principal={}, secret={})",
                                ev.event,
                                ev.ts,
                                ev.principal_id.as_deref().unwrap_or("?"),
                                ev.secret_ref.as_deref().unwrap_or("?"),
                            );
                        }
                    }
                    None => {
                        return Err(anyhow::anyhow!(
                            "receipt audit.event_hash not found in audit log — receipt does not match this log"
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

/// An argument given as text, `@file`, or `-` for stdin.
fn argument(value: &str) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    if value == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        return Ok(buf);
    }
    match value.strip_prefix('@') {
        Some(path) => std::fs::read(path).map_err(|e| anyhow::anyhow!("cannot read {path}: {e}")),
        None => Ok(value.as_bytes().to_vec()),
    }
}

/// Compare the receipt with the parts of a request that were given. Returns
/// their names.
fn compare(
    claims: &Value,
    body: Option<&str>,
    query: Option<&str>,
    headers: &[String],
) -> anyhow::Result<Vec<&'static str>> {
    let headers = headers
        .iter()
        .map(|h| {
            h.split_once(':')
                .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
                .ok_or_else(|| anyhow::anyhow!("write a header as 'Name: value', not '{h}'"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let body = body.map(argument).transpose()?;
    let parts = RequestParts {
        query,
        body: body.as_deref(),
        headers: &headers,
    };
    let wrong = differences(claims, &parts);
    if !wrong.is_empty() {
        anyhow::bail!("this receipt is for another request: {}", wrong.join("; "));
    }
    let given = [
        (query.is_some(), "query"),
        (body.is_some(), "body"),
        (!headers.is_empty(), "headers"),
    ];
    Ok(given.iter().filter(|(yes, _)| *yes).map(|g| g.1).collect())
}

/// Print a verified receipt. Names in it come from agents and policies.
fn describe(claims: &Value, compared: &[&str]) {
    let text = |v: &Value| output::clean(v.as_str().unwrap_or("?"));
    let row = |name: &str, value: String| println!("  {:<13} {value}", format!("{name}:"));
    let request = &claims["request"];

    println!("VALID {} receipt", text(&claims["receipt"]));
    let who = &claims["principal"];
    row(
        "principal",
        format!("{} ({})", text(&who["id"]), text(&who["type"])),
    );
    if claims["service"].is_string() {
        row("service", text(&claims["service"]));
    }
    row("secret_ref", text(&claims["secret_ref"]));
    row(
        "request",
        format!(
            "{} {}",
            text(&request["method"]),
            text(&request["upstream"])
        ),
    );
    if request["params_sha256"].is_string() {
        row("action", text(&request["action"]));
    }
    row("request_hash", text(&request["request_hash"]));
    if let Some(headers) = request["headers"].as_object().filter(|h| !h.is_empty()) {
        let names: Vec<String> = headers.keys().map(|k| output::clean(k)).collect();
        row("headers", names.join(", "));
    }
    if !compared.is_empty() {
        row("compared", format!("{} match", compared.join(", ")));
    }
    let policy = &claims["policy"];
    row(
        "decision",
        format!(
            "{} (rule={})",
            text(&policy["decision"]),
            output::clean(policy["matched_rule"].as_str().unwrap_or("-")),
        ),
    );
    for a in claims["approvals"].as_array().into_iter().flatten() {
        let who: Vec<String> = a["approver_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect();
        row(
            "approval",
            format!(
                "{} approved_by=[{}]",
                text(&a["approval_id"]),
                who.join(", ")
            ),
        );
    }
    row("upstream", outcome(claims));
    row("audit_hash", {
        let audit = &claims["audit"];
        output::clean(
            audit["event_hash"]
                .as_str()
                .or(audit["started_hash"].as_str())
                .unwrap_or("not recorded"),
        )
    });
}

fn outcome(claims: &Value) -> String {
    let upstream = &claims["upstream"];
    match upstream["outcome"].as_str() {
        Some("unknown") => "no answer was seen, and the call may have taken effect".into(),
        Some("not_sent") => "not sent".into(),
        _ => format!(
            "HTTP {} ({}ms)",
            upstream["status"].as_u64().unwrap_or(0),
            claims["latency_ms"].as_u64().unwrap_or(0)
        ),
    }
}
