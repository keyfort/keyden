//! Telling people and other systems what happened.

use crate::clock::{rfc3339, unix_now};
use crate::state::AppState;
use serde_json::{json, Value};
use std::sync::Arc;

/// Send `event_type` to Slack, if it is an approval request, and to every
/// subscribed webhook. Returns at once; deliveries run on their own.
pub(crate) async fn emit(state: &Arc<AppState>, event_type: &str, data: Value) {
    if event_type == "approval.requested" {
        crate::slack::notify::approval_requested(state, &data);
    }
    let subscribers = state.webhooks.lock().await.subscribers(event_type);
    if subscribers.is_empty() {
        return;
    }
    let body = json!({
        "id": uuid::Uuid::now_v7().to_string(),
        "type": event_type,
        "created_at": rfc3339(unix_now()),
        "data": data,
    });
    for endpoint in subscribers {
        let (state, body) = (Arc::clone(state), body.clone());
        tokio::spawn(async move {
            crate::webhooks::deliver(&state, endpoint, body).await;
        });
    }
}
