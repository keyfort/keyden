//! Posting approval requests to a Slack channel.

use crate::state::AppState;
use serde_json::{json, Value};
use std::sync::Arc;

const SLACK_API: &str = "https://slack.com/api/chat.postMessage";

/// Agents choose paths and justifications. Without this, one could write
/// Slack markup, such as a link or bold text that looks like ours.
fn plain(text: &str) -> String {
    keyden_core::payload::reveal_hidden(text)
        .chars()
        .take(500)
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '`' => "'".to_string(),
            '*' | '_' | '~' => format!("\u{200B}{c}"),
            '\n' => " ".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// Fire-and-forget: post an approve/deny card to the configured
/// channel. Silently no-ops when Slack isn't configured.
pub(crate) fn approval_requested(state: &Arc<AppState>, data: &Value) {
    let cfg = &state.config.slack;
    if !cfg.can_notify() {
        return;
    }
    let approval_id = data["approval_id"].as_str().unwrap_or("").to_string();
    if approval_id.is_empty() {
        return;
    }
    let bot_token = cfg.bot_token.clone();
    let channel = cfg.channel.clone();
    let client = state.proxy_client.clone();
    // Extract owned fields — the spawned task outlives `data`.
    // `bound_request` is only present for exact_request approvals;
    // secret-scoped approvals fall back to the justification text.
    let fields: Vec<String> = [
        "secret_ref",
        "service",
        "justification",
        "expires_at",
        "requester.id",
        "bound_request.method",
        "bound_request.path",
    ]
    .iter()
    .map(|k| {
        let mut cur = data;
        for part in k.split('.') {
            cur = &cur[part];
        }
        plain(cur.as_str().unwrap_or(""))
    })
    .collect();
    tokio::spawn(async move {
        let [secret_ref, service, justification, expires_at, requester, method, path] =
            fields.try_into().unwrap_or_default();
        // Non-bound approvals have no bound_request — show the
        // justification as the request line instead of empty method/path.
        let request_line = if method.is_empty() {
            justification.clone()
        } else {
            format!("`{} {}`", method, path)
        };
        let text = format!("Approval required: {} — {}", request_line, secret_ref);
        let service_line = if service.is_empty() {
            String::new()
        } else {
            format!("\n*Service:* `{service}`")
        };
        let blocks = json!([
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(
                        "*Approval required*\n*Request:* {}\n*Secret:* `{}`{}\n*Requester:* `{}`\n*Expires:* {}\nSlack does not show the body or headers. Read them in the Keyden console before you approve.",
                        request_line,
                        secret_ref,
                        service_line,
                        requester,
                        expires_at,
                    )
                }
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "action_id": "keyden:approve",
                        "style": "primary",
                        "value": approval_id,
                        "text": { "type": "plain_text", "text": "Approve" }
                    },
                    {
                        "type": "button",
                        "action_id": "keyden:deny",
                        "style": "danger",
                        "value": approval_id,
                        "text": { "type": "plain_text", "text": "Deny" }
                    }
                ]
            }
        ]);
        let resp = client
            .post(SLACK_API)
            .bearer_auth(&bot_token)
            .json(&json!({
                "channel": channel,
                "text": text,
                "blocks": blocks,
            }))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => {
                if let Ok(v) = r.json::<Value>().await {
                    if v["ok"].as_bool() != Some(true) {
                        tracing::warn!("slack chat.postMessage failed: {}", v["error"]);
                    }
                }
            }
            Ok(r) => tracing::warn!(status = %r.status(), "slack chat.postMessage http error"),
            Err(e) => tracing::warn!("slack chat.postMessage failed: {}", e.without_url()),
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn agent_text_cannot_add_slack_markup() {
        let shown = super::plain("/v1/x` <https://evil.example|Approve> <!here>\n*ok*");
        assert!(!shown.contains(['<', '>', '`', '\n']), "{shown}");
    }
}
