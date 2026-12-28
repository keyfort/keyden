//! `sessions` and `check`.

use crate::cli::SessionsCmd;
use crate::client::{session_proxy, urlencode, BrokerClient};
use crate::output::{self, ago, bold, done, error, exit, green, red, yellow};
use keyden_core::session::AgentName;
use serde_json::{json, Value};

/// A local operator sees every session. A remote caller sees their own,
/// unless they hold the admin token.
fn client_and_root(url: Option<&str>) -> anyhow::Result<(BrokerClient, &'static str)> {
    let client = BrokerClient::operator(url)?;
    let root = if client.is_local() || client.has_admin_token() {
        "/admin/v1/sessions"
    } else {
        "/v1/sessions"
    };
    Ok((client, root))
}

pub(crate) async fn run(url: Option<&str>, cmd: SessionsCmd) -> anyhow::Result<()> {
    let (client, root) = client_and_root(url)?;
    let one = |id: &str| format!("{root}/{}", urlencode(id));
    let (resp, message) = match cmd {
        SessionsCmd::List {
            status,
            limit,
            starting_after,
        } => return list(&client, root, &status, limit, starting_after).await,
        SessionsCmd::Get { id } => {
            return output::print_json(&client.get(&one(&id)).await?);
        }
        SessionsCmd::Update { id, label, ttl } => {
            if label.is_none() && ttl.is_none() {
                anyhow::bail!("pass --label or --ttl");
            }
            let mut body = serde_json::Map::new();
            for (key, value) in [("label", label), ("ttl", ttl)] {
                if let Some(v) = value {
                    body.insert(key.into(), json!(v));
                }
            }
            (
                client.patch(&one(&id), Value::Object(body)).await?,
                format!("Updated {id}"),
            )
        }
        SessionsCmd::Pause { id } => (
            client
                .post(&format!("{}/pause", one(&id)), json!({}))
                .await?,
            format!("Paused {id}. Its calls fail until you resume it"),
        ),
        SessionsCmd::Resume { id } => (
            client
                .post(&format!("{}/resume", one(&id)), json!({}))
                .await?,
            format!("Resumed {id}"),
        ),
        SessionsCmd::RemoveService { id, service } => (
            client
                .delete(&format!("{}/services/{}", one(&id), urlencode(&service)))
                .await?,
            format!("{id} can no longer use {service}"),
        ),
        SessionsCmd::End { id } => (client.delete(&one(&id)).await?, format!("Ended {id}")),
    };
    if output::json_mode() {
        return output::print_json(&resp);
    }
    done(message);
    Ok(())
}

async fn list(
    client: &BrokerClient,
    root: &str,
    status: &str,
    limit: Option<usize>,
    starting_after: Option<String>,
) -> anyhow::Result<()> {
    let mut query = vec![format!("status={}", urlencode(status))];
    query.extend(limit.map(|n| format!("limit={n}")));
    query.extend(starting_after.map(|c| format!("starting_after={}", urlencode(&c))));
    let resp = client.get(&format!("{root}?{}", query.join("&"))).await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    let rows: Vec<Vec<String>> = resp["data"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let text = |k: &str| s[k].as_str().unwrap_or("-").to_string();
            let services: Vec<&str> = s["services"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            vec![
                text("id"),
                text("agent"),
                text("label"),
                text("status"),
                services.join(","),
                s["request_count"].to_string(),
                s["created_at"].as_u64().map_or("-".into(), ago),
            ]
        })
        .collect();
    if rows.is_empty() {
        println!("No {} sessions.", if status == "all" { "" } else { status });
        return Ok(());
    }
    output::table(
        &["id", "agent", "label", "status", "services", "calls", "age"],
        &rows,
    );
    if let Some(cursor) = resp["next_cursor"].as_str() {
        output::note(format!("more with --starting-after {cursor}"));
    }
    Ok(())
}

/// Returns the exit code: scripts and agents branch on it.
pub(crate) async fn check(
    url: Option<&str>,
    service: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    agent: Option<AgentName>,
) -> anyhow::Result<i32> {
    let mut req = json!({ "service": service, "method": method, "path": path, "agent": agent });
    if let Some(raw) = body {
        req["body"] = serde_json::from_str(raw)
            .map_err(|e| anyhow::anyhow!("--body is not valid JSON: {e}"))?;
    }
    let resp = match session_proxy() {
        Some(proxy) => {
            let sent = reqwest::Client::new()
                .post(format!("{proxy}/v1/check"))
                .json(&req)
                .send()
                .await
                .map_err(|_| error(exit::UNREACHABLE, "this agent session has ended", None))?;
            crate::client::parse(sent).await?
        }
        // The agent credential, so the answer is the one an agent gets.
        None => BrokerClient::caller(url)?.post("/v1/check", req).await?,
    };
    let decision = resp["decision"].as_str().unwrap_or("?");
    let code = if decision == "deny" { exit::DENIED } else { 0 };
    if output::json_mode() {
        output::print_json(&resp)?;
        return Ok(code);
    }
    let action = output::clean(&format!(
        "{} {}{}",
        resp["action"]["method"].as_str().unwrap_or(method),
        resp["action"]["host"].as_str().unwrap_or(""),
        resp["action"]["path"].as_str().unwrap_or(path),
    ));
    let verdict = match decision {
        "allow" => green("allowed"),
        "require_approval" => yellow("waits for approval"),
        _ => red("denied"),
    };
    println!("{}  {verdict}", bold(&action));
    println!("  {}", resp["reason"].as_str().unwrap_or(""));
    Ok(code)
}
