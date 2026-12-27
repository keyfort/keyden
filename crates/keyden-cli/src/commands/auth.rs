//! Token exchange for CI.

use crate::cli::AuthCmd;
use crate::client::BrokerClient;
use crate::output;

pub(crate) async fn auth(url: Option<&str>, cmd: AuthCmd) -> anyhow::Result<()> {
    match cmd {
        AuthCmd::Github { audience } => auth_github(url, &audience).await,
    }
}

/// `keyden auth github` — GitHub Actions OIDC → keyden token.
/// Reads ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN (set in every Actions
/// job), requests an OIDC JWT for `audience`, exchanges it at
/// POST /v1/token/github, prints the keyden token to stdout.
pub(crate) async fn auth_github(url: Option<&str>, audience: &str) -> anyhow::Result<()> {
    let req_url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL").map_err(|_| {
        anyhow::anyhow!(
            "ACTIONS_ID_TOKEN_REQUEST_URL not set — `keyden auth github` runs \
             inside GitHub Actions jobs (needs `permissions: id-token: write`)"
        )
    })?;
    let req_token = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .map_err(|_| anyhow::anyhow!("ACTIONS_ID_TOKEN_REQUEST_TOKEN not set"))?;

    let resp = reqwest::Client::new()
        .get(&req_url)
        .query(&[("audience", audience)])
        .header(
            reqwest::header::AUTHORIZATION,
            format!("bearer {req_token}"),
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?
        .error_for_status()?;
    let body: serde_json::Value = resp.json().await?;
    let github_token = body
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("GitHub OIDC response missing 'value'"))?;

    let client = BrokerClient::caller(url)?;
    let out = client
        .post(
            "/v1/token/github",
            serde_json::json!({ "github_token": github_token }),
        )
        .await?;
    if output::json_mode() {
        return output::print_json(&out);
    }
    let token = out
        .get("access_token")
        .and_then(|t| t.as_str())
        .ok_or_else(|| anyhow::anyhow!("broker response missing access_token"))?;
    if let Some(p) = out.get("principal") {
        eprintln!(
            "keyden token issued for {} ({})",
            p["id"].as_str().unwrap_or("?"),
            p["attributes"]["repository"].as_str().unwrap_or("?")
        );
    }
    println!("{token}");
    Ok(())
}

/// `keyden whoami`: the identity agent sessions start from here.
pub(crate) async fn whoami(url: Option<&str>) -> anyhow::Result<()> {
    let client = BrokerClient::caller(url)?;
    let me = client.get("/v1/whoami").await?;
    if output::json_mode() {
        return output::print_json(&me);
    }
    println!(
        "{}  {}",
        output::bold(me["id"].as_str().unwrap_or("?")),
        me["type"].as_str().unwrap_or("?").to_lowercase()
    );
    for (k, v) in me["attributes"].as_object().into_iter().flatten() {
        println!("  {k}  {}", v.as_str().unwrap_or("?"));
    }
    if client.is_local() {
        output::note("agents started here use this identity; you approve as operator:local");
    }
    Ok(())
}
