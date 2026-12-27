//! OAuth connections.

use crate::cli::OauthCmd;
use crate::client::{urlencode, BrokerClient};
use crate::output;

pub(crate) async fn oauth(url: Option<&str>, cmd: OauthCmd) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    match cmd {
        OauthCmd::Status => {
            let resp = client.get("/admin/v1/oauth").await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("no oauth services");
                return Ok(());
            }
            for row in data {
                println!(
                    "{:<24} {:<16} {:<16} account={} expires={}",
                    row["service"].as_str().unwrap_or("?"),
                    row["provider"].as_str().unwrap_or("?"),
                    row["status"].as_str().unwrap_or("?"),
                    row["account"].as_str().unwrap_or("-"),
                    row["expires_at"]
                        .as_i64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into()),
                );
            }
            Ok(())
        }
        OauthCmd::Connect { service, open } => {
            let resp = client
                .get(&format!(
                    "/admin/v1/oauth/{}/authorize",
                    urlencode(&service)
                ))
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let authorize_url = resp["start_url"]
                .as_str()
                .or_else(|| resp["authorize_url"].as_str())
                .ok_or_else(|| anyhow::anyhow!("broker response missing start_url"))?;
            println!("{authorize_url}");
            if open {
                if super::open_browser(authorize_url).is_err() {
                    output::note("no browser opened here; open the link yourself");
                }
            } else {
                eprintln!("open this URL, approve access, then run: keyden oauth status");
            }
            Ok(())
        }
        OauthCmd::Refresh { service } => {
            let resp = client
                .post(
                    &format!("/admin/v1/oauth/{}/refresh", urlencode(&service)),
                    serde_json::json!({}),
                )
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            println!(
                "refreshed {} expires={}",
                service,
                resp["expires_at"]
                    .as_i64()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into())
            );
            Ok(())
        }
        OauthCmd::Disconnect { service } => {
            client
                .delete(&format!("/admin/v1/oauth/{}", urlencode(&service)))
                .await?;
            println!("disconnected {service}");
            Ok(())
        }
    }
}
