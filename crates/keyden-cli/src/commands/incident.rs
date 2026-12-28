//! Incident response: explain, break-glass, revoke, and kill switch.

use crate::cli::{BreakglassCmd, ExplainArgs, PrincipalCmd};
use crate::client::{urlencode, BrokerClient};
use crate::output;
use serde_json::{json, Value};

pub(crate) async fn explain(url: Option<&str>, args: ExplainArgs) -> anyhow::Result<()> {
    let ExplainArgs {
        principal_id,
        secret_ref,
        principal_type,
        attrs,
        op,
        delivery,
        action,
    } = args;
    let client = BrokerClient::operator(url)?;
    let mut attributes = serde_json::Map::new();
    for a in &attrs {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--attr must be key=value"))?;
        attributes.insert(k.to_string(), serde_json::json!(v));
    }
    let mut body = serde_json::json!({
        "principal_id": principal_id,
        "principal_type": principal_type,
        "attributes": attributes,
        "secret_ref": secret_ref,
        "operation": op,
    });
    if let Some(d) = delivery {
        body["delivery_mode"] = serde_json::json!(d);
    }
    if let Some(act) = action {
        body["action"] = serde_json::json!(act);
    }
    let resp = client.post("/admin/v1/explain", body).await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    let d = &resp["decision"];
    println!(
        "decision: {} — {}",
        d["kind"].as_str().unwrap_or("?"),
        d["reason"].as_str().unwrap_or("")
    );
    if let Some(rule) = d["matched_rule"].as_str() {
        println!("matched rule: {rule}");
    }
    if let Some(rules) = resp["rules"].as_array() {
        println!();
        for r in rules {
            println!(
                "  {:<20} {:<18} {:<5} {}",
                r["rule"].as_str().unwrap_or("?"),
                r["effect"].as_str().unwrap_or("?"),
                if r["matched"].as_bool() == Some(true) {
                    "HIT"
                } else {
                    "-"
                },
                r["reason"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

pub(crate) async fn breakglass(url: Option<&str>, cmd: BreakglassCmd) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    match cmd {
        BreakglassCmd::Request(args) => {
            let ttl = args
                .ttl
                .as_deref()
                .map(|t| {
                    keyden_core::policy::parse_duration_secs(t)
                        .ok_or_else(|| anyhow::anyhow!("--ttl must look like 30m, 1h, 2h"))
                })
                .transpose()?;
            let body = json!({
                "principal_id": args.principal_id,
                "principal_type": args.principal_type,
                "secret_ref": args.secret_ref,
                "justification": args.justification,
                "delivery_mode": args.delivery,
                "ttl_secs": ttl,
            });
            let resp = client.post("/admin/v1/breakglass", body).await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            output::done("Requested. Another operator has 15 minutes to confirm it");
            let id = resp["id"].as_str().unwrap_or("?");
            output::next_steps(&[(
                &format!("keyden breakglass confirm {id}"),
                "for the other operator to run",
            )]);
        }
        BreakglassCmd::List => {
            let resp = client.get("/admin/v1/breakglass").await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let text = |row: &Value, field: &str| row[field].as_str().unwrap_or("?").to_string();
            let rows: Vec<Vec<String>> = resp["data"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    [
                        "id",
                        "requested_by",
                        "principal_id",
                        "secret_ref",
                        "justification",
                    ]
                    .map(|f| text(r, f))
                    .to_vec()
                })
                .collect();
            if rows.is_empty() {
                println!("No emergency request is waiting.");
            } else {
                output::table(&["id", "asked by", "for", "secret", "reason"], &rows);
            }
        }
        BreakglassCmd::Confirm { id } => {
            let path = format!("/admin/v1/breakglass/{}/confirm", urlencode(&id));
            let resp = client.post(&path, json!({})).await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let text = |field: &str| output::clean(resp[field].as_str().unwrap_or("?"));
            eprintln!(
                "Emergency grant for {} on {}, valid for {} seconds. Pass it on privately:",
                text("principal_id"),
                text("secret_ref"),
                resp["ttl_secs"]
            );
            println!("{}", text("grant_token"));
            output::note("they use it as KEYDEN_TOKEN=<grant> keyden get <secret_ref>");
        }
    }
    Ok(())
}

pub(crate) async fn revoke(
    url: Option<&str>,
    value: &str,
    target_type: &str,
    reason: Option<&str>,
) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let mut body = serde_json::json!({
        "target": { "type": target_type, "value": value },
    });
    if let Some(r) = reason {
        body["reason"] = serde_json::json!(r);
    }
    let resp = client.post("/admin/v1/revoke", body).await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    let kind = match target_type {
        "secret_ref" => "secret",
        other => other,
    };
    output::done(format!(
        "Revoked {kind} {}",
        output::bold(&output::clean(value))
    ));
    Ok(())
}

pub(crate) async fn principal(url: Option<&str>, cmd: PrincipalCmd) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    match cmd {
        PrincipalCmd::Disable { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/principals/{}/disable", urlencode(&id)),
                    serde_json::json!({}),
                )
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            if resp["changed"] == false {
                println!("{} was already disabled.", output::clean(&id));
                return Ok(());
            }
            output::done(format!(
                "Disabled {}. Its calls are refused from now on",
                output::bold(&output::clean(&id))
            ));
        }
        PrincipalCmd::Enable { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/principals/{}/enable", urlencode(&id)),
                    serde_json::json!({}),
                )
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            if resp["changed"] == false {
                println!("{} was already enabled.", output::clean(&id));
                return Ok(());
            }
            output::done(format!(
                "Enabled {}. Policy decides about its calls again",
                output::bold(&output::clean(&id))
            ));
        }
        PrincipalCmd::Disabled => {
            let resp = client.get("/admin/v1/principals/disabled").await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("No caller is disabled.");
            } else {
                for id in data {
                    println!("{}", id.as_str().unwrap_or("?"));
                }
            }
        }
    }
    Ok(())
}
