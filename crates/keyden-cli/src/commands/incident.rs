//! Incident response: explain, break-glass, revoke, and kill switch.

use crate::cli::{BreakglassArgs, PrincipalCmd};
use crate::client::BrokerClient;
use crate::output;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn explain(
    url: Option<&str>,
    principal_id: &str,
    secret_ref: &str,
    principal_type: &str,
    attrs: &[String],
    op: &str,
    delivery: Option<&str>,
    action: Option<&str>,
) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let mut attributes = serde_json::Map::new();
    for a in attrs {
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

pub(crate) async fn breakglass(url: Option<&str>, a: BreakglassArgs) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let ttl_secs = a
        .ttl
        .as_deref()
        .map(|t| {
            keyden_core::policy::parse_duration_secs(t)
                .ok_or_else(|| anyhow::anyhow!("--ttl must look like 30m, 1h, 2h"))
        })
        .transpose()?;
    let mut body = serde_json::json!({
        "principal_id": a.principal_id,
        "principal_type": a.principal_type,
        "secret_ref": a.secret_ref,
        "justification": a.justification,
        "second_approver": a.second_approver,
    });
    if let Some(d) = &a.delivery {
        body["delivery_mode"] = serde_json::json!(d);
    }
    if let Some(s) = ttl_secs {
        body["ttl_secs"] = serde_json::json!(s);
    }
    let resp = client.post("/admin/v1/breakglass", body).await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    println!("break-glass grant issued");
    println!(
        "  principal:   {}",
        resp["principal_id"].as_str().unwrap_or("?")
    );
    println!(
        "  secret_ref:  {}",
        resp["secret_ref"].as_str().unwrap_or("?")
    );
    println!(
        "  deliveries:  {}",
        resp["delivery_modes"]
            .as_array()
            .map(|a| a
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", "))
            .unwrap_or_default()
    );
    println!("  ttl_secs:    {}", resp["ttl_secs"].as_u64().unwrap_or(0));
    println!(
        "  expires_at:  {}",
        resp["expires_at"].as_u64().unwrap_or(0)
    );
    println!(
        "grant_token: {}",
        resp["grant_token"].as_str().unwrap_or("?")
    );
    eprintln!("use as: KEYDEN_TOKEN=<grant_token> keyden get <secret_ref>");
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
    println!(
        "revoked {} '{}'",
        resp["target"]["type"].as_str().unwrap_or(target_type),
        resp["target"]["value"].as_str().unwrap_or(value),
    );
    Ok(())
}

pub(crate) async fn principal(url: Option<&str>, cmd: PrincipalCmd) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    match cmd {
        PrincipalCmd::Disable { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/principals/{id}/disable"),
                    serde_json::json!({}),
                )
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            println!(
                "principal {} disabled (changed={})",
                resp["id"].as_str().unwrap_or(&id),
                resp["changed"].as_bool().unwrap_or(false)
            );
        }
        PrincipalCmd::Enable { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/principals/{id}/enable"),
                    serde_json::json!({}),
                )
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            println!(
                "principal {} enabled (changed={})",
                resp["id"].as_str().unwrap_or(&id),
                resp["changed"].as_bool().unwrap_or(false)
            );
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
                println!("no disabled principals");
            } else {
                for id in data {
                    println!("{}", id.as_str().unwrap_or("?"));
                }
            }
        }
    }
    Ok(())
}
