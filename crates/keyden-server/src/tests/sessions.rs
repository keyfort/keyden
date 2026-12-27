//! Agent session scope and lifecycle.

use super::*;

#[tokio::test]
async fn session_token_calls_p_but_cannot_inject_or_escape_scope() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    let created = h
        .client
        .post(format!("{}/v1/sessions", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Idempotency-Key", "sess-1")
        .json(&serde_json::json!({
            "services": ["stripe"],
            "ttl": "1h",
            "label": "test-run"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let body: serde_json::Value = created.json().await.unwrap();
    let session_tok = body["token"].as_str().unwrap().to_string();
    let session_id = body["id"].as_str().unwrap().to_string();
    assert!(session_tok.starts_with("kd_sess_"));
    assert_eq!(body["run_plan"][0]["name"], "stripe");
    assert_eq!(
        body["run_plan"][0]["placeholders"]["STRIPE_API_KEY"],
        "keyden-managed"
    );

    let listed: serde_json::Value = h
        .client
        .get(format!("{}/v1/sessions?status=live", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == session_id));

    let admin_list: serde_json::Value = h
        .client
        .get(format!("{}/admin/v1/sessions?status=live", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(admin_list["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == session_id && row.get("token").is_none()));

    let check: serde_json::Value = h
        .client
        .post(format!("{}/v1/check", h.base_url))
        .bearer_auth(&session_tok)
        .json(&serde_json::json!({
            "service": "stripe",
            "method": "GET",
            "path": "/v1/customers/cus_123"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(check["object"], "check");
    assert!(check["decision"].as_str().is_some());

    let address = h
        .client
        .get(format!("{}/r/127.0.0.1/v1/customers/cus_123", h.base_url))
        .header("X-Keyden-Token", &session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(address.status(), 409);

    let replay = h
        .client
        .post(format!("{}/v1/sessions", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Idempotency-Key", "sess-1")
        .json(&serde_json::json!({
            "services": ["stripe"],
            "ttl": "1h",
            "label": "test-run"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 409);
    let replay_body: serde_json::Value = replay.json().await.unwrap();
    assert!(replay_body.get("token").is_none());

    let me: serde_json::Value = h
        .client
        .get(format!("{}/v1/sessions/me", h.base_url))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["id"], session_id);
    assert!(me.get("token").is_none());

    let me_services: serde_json::Value = h
        .client
        .get(format!("{}/v1/sessions/me/services", h.base_url))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me_services["data"][0]["name"], "stripe");

    let ok = h
        .client
        .get(format!(
            "{}/p/stripe/v1/customers/cus_123?limit=5",
            h.base_url
        ))
        .header("X-Keyden-Token", &session_tok)
        .header("Authorization", "Bearer keyden-managed")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    let inject = h
        .client
        .post(format!("{}/v1/inject", h.base_url))
        .bearer_auth(&session_tok)
        .header("Idempotency-Key", "inj-sess")
        .json(&serde_json::json!({"secret_ref": "static/prod/stripe", "format": "raw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(inject.status(), 403);

    let scoped = h
        .client
        .get(format!("{}/p/custom/v1/x", h.base_url))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(scoped.status(), 403);

    let ended = h
        .client
        .delete(format!("{}/v1/sessions/{session_id}", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(ended.status(), 200);

    let after = h
        .client
        .get(format!(
            "{}/p/stripe/v1/customers/cus_123?limit=5",
            h.base_url
        ))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);
}

#[tokio::test]
async fn session_lifecycle_pause_rename_narrow_and_self_end() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    let created = h
        .client
        .post(format!("{}/v1/sessions", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Idempotency-Key", "sess-life-1")
        .json(&serde_json::json!({
            "services": ["stripe", "custom"],
            "ttl": "1h",
            "label": "life-run"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let body: serde_json::Value = created.json().await.unwrap();
    let session_tok = body["token"].as_str().unwrap().to_string();
    let session_id = body["id"].as_str().unwrap().to_string();

    let bad_label = h
        .client
        .post(format!("{}/v1/sessions", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Idempotency-Key", "sess-life-bad")
        .json(&serde_json::json!({
            "services": ["stripe"],
            "ttl": "1h",
            "label": "bad\u{200b}name"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_label.status(), 400);

    let renamed: serde_json::Value = h
        .client
        .patch(format!("{}/admin/v1/sessions/{session_id}", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .json(&serde_json::json!({ "label": "payments", "ttl": "30m" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(renamed["label"], "payments");
    assert_eq!(renamed["status"], "active");

    let paused = h
        .client
        .post(format!(
            "{}/admin/v1/sessions/{session_id}/pause",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(paused.status(), 200);
    let paused_body: serde_json::Value = paused.json().await.unwrap();
    assert_eq!(paused_body["status"], "paused");

    let blocked = h
        .client
        .get(format!(
            "{}/p/stripe/v1/customers/cus_123?limit=5",
            h.base_url
        ))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 401);
    let blocked_body: serde_json::Value = blocked.json().await.unwrap();
    assert_eq!(blocked_body["error"]["code"], "SESSION_PAUSED");

    let live: serde_json::Value = h
        .client
        .get(format!("{}/admin/v1/sessions?status=live", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(live["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == session_id && row["status"] == "paused"));

    let resumed = h
        .client
        .post(format!(
            "{}/admin/v1/sessions/{session_id}/resume",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resumed.status(), 200);

    let narrowed: serde_json::Value = h
        .client
        .delete(format!(
            "{}/admin/v1/sessions/{session_id}/services/custom",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(narrowed["services"], serde_json::json!(["stripe"]));

    let escaped = h
        .client
        .get(format!("{}/p/custom/v1/customers/cus_1", h.base_url))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(escaped.status(), 403);

    let last = h
        .client
        .delete(format!(
            "{}/admin/v1/sessions/{session_id}/services/stripe",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(last.status(), 400);

    let session_patch = h
        .client
        .patch(format!("{}/v1/sessions/{session_id}", h.base_url))
        .bearer_auth(&session_tok)
        .json(&serde_json::json!({ "label": "stolen" }))
        .send()
        .await
        .unwrap();
    assert_eq!(session_patch.status(), 403);

    let used: serde_json::Value = h
        .client
        .get(format!("{}/v1/sessions/{session_id}", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(used["request_count"].as_u64().unwrap_or(0) >= 1);

    let audit: serde_json::Value = h
        .client
        .get(format!(
            "{}/admin/v1/audit?session_id={session_id}&limit=20",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|ev| { ev["extra"]["session_id"] == session_id }));
    assert!(!audit["data"].as_array().unwrap().is_empty());

    let self_end = h
        .client
        .delete(format!("{}/v1/sessions/me", h.base_url))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(self_end.status(), 200);

    let after = h
        .client
        .get(format!(
            "{}/p/stripe/v1/customers/cus_123?limit=5",
            h.base_url
        ))
        .bearer_auth(&session_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);
}
