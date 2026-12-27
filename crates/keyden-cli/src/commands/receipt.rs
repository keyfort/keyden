//! Offline receipt verification.

use crate::cli::ReceiptCmd;
use crate::client::BrokerClient;
use crate::output;

pub(crate) async fn receipt(url: Option<&str>, cmd: ReceiptCmd) -> anyhow::Result<()> {
    match cmd {
        ReceiptCmd::Verify {
            jws,
            jwks,
            audit_log,
        } => {
            let json = output::json_mode();
            let raw_jws = if jws == "-" {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else if let Some(path) = jws.strip_prefix('@') {
                std::fs::read_to_string(path)?
            } else {
                jws
            };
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
            if json {
                println!("{}", serde_json::to_string_pretty(&claims)?);
            } else {
                println!("VALID keyden-action-v1 receipt");
                println!(
                    "  principal:    {} ({})",
                    claims["principal"]["id"].as_str().unwrap_or("?"),
                    claims["principal"]["type"].as_str().unwrap_or("?"),
                );
                if let Some(svc) = claims["service"].as_str() {
                    println!("  service:      {svc}");
                }
                println!(
                    "  secret_ref:   {}",
                    claims["secret_ref"].as_str().unwrap_or("?")
                );
                println!(
                    "  request:      {} {}",
                    claims["request"]["method"].as_str().unwrap_or("?"),
                    claims["request"]["upstream"].as_str().unwrap_or("?"),
                );
                println!(
                    "  request_hash: {}",
                    claims["request"]["request_hash"].as_str().unwrap_or("?")
                );
                println!(
                    "  decision:     {} (rule={})",
                    claims["policy"]["decision"].as_str().unwrap_or("?"),
                    claims["policy"]["matched_rule"].as_str().unwrap_or("-"),
                );
                if let Some(approvals) = claims["approvals"].as_array() {
                    if !approvals.is_empty() {
                        for a in approvals {
                            let id = a["approval_id"].as_str().unwrap_or("?");
                            let who: Vec<&str> = a["approver_ids"]
                                .as_array()
                                .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                                .unwrap_or_default();
                            println!("  approval:     {id} approved_by=[{}]", who.join(", "));
                        }
                    }
                }
                println!(
                    "  upstream:     HTTP {} ({}ms)",
                    claims["upstream"]["status"].as_u64().unwrap_or(0),
                    claims["latency_ms"].as_u64().unwrap_or(0),
                );
                println!(
                    "  audit_hash:   {}",
                    claims["audit"]["event_hash"].as_str().unwrap_or("?")
                );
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
                            println!("  audit chain: INTACT ({} events)", events.len());
                        }
                    }
                    Some(bad) => {
                        return Err(anyhow::anyhow!("audit chain BROKEN at event {}", bad + 1));
                    }
                }
                let want = claims["audit"]["event_hash"].as_str().unwrap_or("");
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
                                "  audit event: {} (ts={}, principal={}, secret={})",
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
