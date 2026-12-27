//! `approvals`, `approve`, `deny`, and `request`.

use crate::cli::DecisionArgs;
use crate::client::{urlencode, BrokerClient};
use crate::output::{self, bold, dim, done, error, exit, next_steps, red, yellow};
use keyden_types::SecretRef;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

/// The end of an id is random; the start is a timestamp that requests
/// made together share.
const SHORT_ID: usize = 8;

fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap_or("?")
}

fn short_id(a: &Value) -> &str {
    let id = text(a, "/id");
    &id[id.len().saturating_sub(SHORT_ID)..]
}

fn data(resp: &Value) -> Vec<Value> {
    resp["data"].as_array().cloned().unwrap_or_default()
}

pub(crate) async fn list(url: Option<&str>, status: &str, mine: bool) -> anyhow::Result<()> {
    let query = if status == "all" {
        String::new()
    } else {
        format!("?status={}", urlencode(status))
    };
    let resp = if mine {
        BrokerClient::caller(url)?
            .get(&format!("/v1/approvals{query}"))
            .await?
    } else {
        BrokerClient::operator(url)?
            .get(&format!("/admin/v1/approvals{query}"))
            .await?
    };
    if output::json_mode() {
        return output::print_json(&resp);
    }
    let items = data(&resp);
    if items.is_empty() {
        match status {
            "pending" => println!("Nothing is waiting for a decision."),
            _ => println!("No matching requests."),
        }
        return Ok(());
    }
    for (i, a) in items.iter().enumerate() {
        if i > 0 {
            println!();
        }
        print_request(a);
    }
    if !mine && items.iter().any(|a| a["status"] == "pending") {
        next_steps(&[
            (
                &format!("keyden approve {}", short_id(&items[0])),
                "allow it once",
            ),
            (&format!("keyden deny {}", short_id(&items[0])), "refuse it"),
        ]);
    }
    Ok(())
}

/// Everything an approver needs to judge a request. All of it comes from
/// the agent or the broker, so control characters are removed.
fn print_request(a: &Value) {
    let status = match text(a, "/status") {
        "pending" => yellow("pending"),
        "approved" => output::green("approved"),
        "denied" => red("denied"),
        other => dim(other),
    };
    let bound = &a["bound_request"];
    let title = if bound.is_object() {
        format!(
            "{} {}{}",
            text(bound, "/method"),
            text(bound, "/host"),
            text(bound, "/path")
        )
    } else {
        format!("Grant for {}", text(a, "/secret_ref"))
    };
    println!("{}  {status}", bold(&output::clean(&title)));
    println!(
        "  {}",
        dim(&output::clean(&format!(
            "id {}  from {}  at {}",
            short_id(a),
            text(a, "/requester/id"),
            text(a, "/created_at")
        )))
    );
    if bound.is_object() {
        print_body(&bound["body"]);
    } else {
        println!("  reason: {}", output::clean(text(a, "/justification")));
    }
}

fn print_body(body: &Value) {
    if !body.is_object() {
        return;
    }
    let size = body["size"].as_u64().unwrap_or(0);
    let Some(raw) = body["text"].as_str() else {
        println!(
            "  {}",
            yellow(&format!("body: {size} bytes that are not text"))
        );
        return;
    };
    let pretty = serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| raw.to_string());
    for line in output::clean(&pretty).lines() {
        println!("    {line}");
    }
    if body["truncated"] == true {
        println!(
            "  {}",
            yellow(&format!(
                "only the first part of {size} bytes is shown; approving covers all of it"
            ))
        );
    }
}

/// Find the pending request a person means.
async fn find(client: &BrokerClient, id: Option<&str>) -> anyhow::Result<Value> {
    let pending = data(&client.get("/admin/v1/approvals?status=pending").await?);
    let matches: Vec<&Value> = pending
        .iter()
        .filter(|a| id.is_none_or(|want| text(a, "/id").ends_with(want)))
        .collect();
    match (matches.as_slice(), id) {
        ([one], _) => Ok((*one).clone()),
        ([], None) => Err(error(
            exit::ERROR,
            "nothing is waiting for a decision",
            None,
        )),
        ([], Some(id)) => Err(error(
            exit::ERROR,
            format!("no pending request ends in '{id}'"),
            "it may have expired or been decided; run `keyden approvals`",
        )),
        _ => Err(error(
            exit::ERROR,
            format!("{} requests are waiting", matches.len()),
            "say which one with the id from `keyden approvals`",
        )),
    }
}

pub(crate) async fn decide(
    url: Option<&str>,
    args: DecisionArgs,
    approve: bool,
) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let request = find(&client, args.id.as_deref()).await?;
    if !args.yes {
        if !output::interactive() {
            return Err(error(
                exit::ERROR,
                "a decision needs confirmation",
                "review it with `keyden approvals`, then pass --yes",
            ));
        }
        print_request(&request);
        println!();
        let question = if approve {
            "Approve this request?"
        } else {
            "Deny this request?"
        };
        if !output::confirm(question, false)? {
            println!("No decision made.");
            return Ok(());
        }
    }
    let resp = send_decision(&client, &request, approve, args.note).await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    print_outcome(&resp, approve);
    Ok(())
}

async fn send_decision(
    client: &BrokerClient,
    request: &Value,
    approve: bool,
    note: Option<String>,
) -> anyhow::Result<Value> {
    client
        .post(
            &format!(
                "/admin/v1/approvals/{}/decision",
                urlencode(text(request, "/id"))
            ),
            json!({
                "decision": if approve { "approved" } else { "denied" },
                "note": note,
            }),
        )
        .await
}

fn print_outcome(resp: &Value, approve: bool) {
    if !approve {
        done("Denied. The agent gets an error for this call");
    } else if resp["status"] == "pending" {
        done("Your approval is recorded. It still needs another approver");
    } else if resp["approval_binding"] == "exact_request" {
        done("Approved. This exact request runs once");
    } else {
        done("Approved. The requester can collect the grant");
    }
}

/// Stay open and decide requests as they arrive.
pub(crate) async fn watch(url: Option<&str>) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    if !output::interactive() {
        anyhow::bail!("--watch needs a terminal");
    }
    let mut seen = HashSet::new();
    output::note("waiting for requests; press Ctrl-C to stop");
    loop {
        for a in data(&client.get("/admin/v1/approvals?status=pending").await?) {
            if !seen.insert(text(&a, "/id").to_string()) {
                continue;
            }
            println!();
            print_request(&a);
            let answer = output::prompt("  [a]pprove, [d]eny, or Enter to skip: ")?;
            let approve = match answer.to_ascii_lowercase().as_str() {
                "a" | "approve" => true,
                "d" | "deny" => false,
                _ => {
                    println!("Skipped. It stays in `keyden approvals`.");
                    continue;
                }
            };
            // It may have expired while the prompt was open.
            match send_decision(&client, &a, approve, None).await {
                Ok(resp) => print_outcome(&resp, approve),
                Err(e) => {
                    output::report(&e);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub(crate) async fn request(
    url: Option<&str>,
    secret_ref: &str,
    reason: &str,
    ttl: Option<String>,
    delivery: Vec<String>,
) -> anyhow::Result<()> {
    SecretRef::parse(secret_ref)?;
    let mut body = json!({ "secret_ref": secret_ref, "justification": reason });
    if let Some(ttl) = ttl {
        body["ttl_seconds"] = keyden_core::policy::parse_duration_secs(&ttl)
            .ok_or_else(|| anyhow::anyhow!("--ttl must look like 30m or 1h"))?
            .into();
    }
    if !delivery.is_empty() {
        body["delivery_modes"] = json!(delivery);
    }
    let resp = BrokerClient::caller(url)?
        .post("/v1/approvals", body)
        .await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    done(format!("Requested a grant for {}", bold(secret_ref)));
    println!("  id {}", short_id(&resp));
    next_steps(&[("keyden approvals --mine", "see whether it was approved")]);
    Ok(())
}
