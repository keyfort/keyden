//! Webhook endpoints.

use crate::cli::WebhookCmd;
use crate::client::BrokerClient;
use crate::output;

pub(crate) async fn webhook(url: Option<&str>, cmd: WebhookCmd) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    match cmd {
        WebhookCmd::List => {
            let resp = client.get("/admin/v1/webhooks").await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("no webhook endpoints");
                return Ok(());
            }
            for w in data {
                println!(
                    "{}  {:<8} {:<50} events={}",
                    w["id"].as_str().unwrap_or("?"),
                    if w["enabled"].as_bool() == Some(true) {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    w["url"].as_str().unwrap_or("?"),
                    w["events"]
                        .as_array()
                        .map(|e| e
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(","))
                        .unwrap_or_default(),
                );
            }
        }
        WebhookCmd::Add { endpoint, events } => {
            let mut body = serde_json::json!({ "url": endpoint });
            if !events.is_empty() {
                body["events"] = serde_json::json!(events);
            }
            let resp = client.post("/admin/v1/webhooks", body).await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            println!("webhook {} registered", resp["id"].as_str().unwrap_or("?"));
            println!("url:    {}", resp["url"].as_str().unwrap_or("?"));
            println!("secret: {}", resp["secret"].as_str().unwrap_or("?"));
            eprintln!("store this secret — it is shown only once and verifies X-Broker-Signature");
        }
        WebhookCmd::Remove { id } => {
            client.delete(&format!("/admin/v1/webhooks/{id}")).await?;
            println!("webhook {id} deleted");
        }
        WebhookCmd::Test { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/webhooks/{id}/test"),
                    serde_json::json!({}),
                )
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            println!("test event queued for {id}");
            let _ = resp;
        }
    }
    Ok(())
}
