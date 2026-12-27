//! Live approvals: quorum, single use, deny, and kill switch.

use super::*;

#[tokio::test]
async fn live_pause_and_approve_quorum_single_use_and_no_grant_bypass() {
    let h = TestHarness::start().await;
    let agent = Principal {
        id: "agent:support-bot".into(),
        principal_type: PrincipalType::Agent,
        attributes: Default::default(),
    };
    let agent_tok = h.state.tokens.issue(&agent).unwrap();
    let finance_tok = h.token_for("human:alice", PrincipalType::Human, &[("role", "finance")]);
    let lead_tok = h.token_for("human:bob", PrincipalType::Human, &[("role", "lead")]);

    // 1. Secret-scoped approval grant JWT must NOT bypass `approval_binding: exact_request`.
    let grant_tok = h
        .state
        .tokens
        .issue_grant(&agent, "static/prod/stripe", &["proxy".to_string()], 300)
        .unwrap();
    let resp = h
        .client
        .post(format!("{}/p/stripe/v1/refunds", h.base_url))
        .bearer_auth(&grant_tok)
        .header("Prefer", "wait=0")
        .body(r#"{"charge":"ch_bypass","amount":10}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let err: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "APPROVAL_REQUIRED");
    let async_approval_id = err["error"]["details"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Bound approval cannot be exchanged for a reusable grant via /v1/approvals/{id}/use.
    for tok in [&finance_tok, &lead_tok] {
        let r = h
            .client
            .post(format!(
                "{}/admin/v1/approvals/{}/decision",
                h.base_url, async_approval_id
            ))
            .bearer_auth(tok)
            .header("X-Admin-Token", &h.admin_token)
            .json(&json!({ "decision": "approved" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let use_resp = h
        .client
        .post(format!(
            "{}/v1/approvals/{}/use",
            h.base_url, async_approval_id
        ))
        .bearer_auth(&agent_tok)
        .header("Idempotency-Key", "k1")
        .send()
        .await
        .unwrap();
    assert_eq!(use_resp.status(), 400);

    // 2. Body tampering with X-Keyden-Approval-Id fails closed WITHOUT burning uses.
    let tampered = h
        .client
        .post(format!("{}/p/stripe/v1/refunds", h.base_url))
        .bearer_auth(&agent_tok)
        .header("X-Keyden-Approval-Id", &async_approval_id)
        .body(r#"{"charge":"ch_bypass","amount":999999}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(tampered.status(), 403);

    // Exact replay succeeds once...
    let replayed = h
        .client
        .post(format!("{}/p/stripe/v1/refunds", h.base_url))
        .bearer_auth(&agent_tok)
        .header("X-Keyden-Approval-Id", &async_approval_id)
        .body(r#"{"charge":"ch_bypass","amount":10}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(replayed.status(), 200);

    // ...and second replay is rejected (single-use burned!).
    let replay_again = h
        .client
        .post(format!("{}/p/stripe/v1/refunds", h.base_url))
        .bearer_auth(&agent_tok)
        .header("X-Keyden-Approval-Id", &async_approval_id)
        .body(r#"{"charge":"ch_bypass","amount":10}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_again.status(), 403);

    // 3. Live pause-and-approve: request blocks on the wire until 2-of-2 quorum completes.
    let base_url = h.base_url.clone();
    let client_bg = h.client.clone();
    let tok_bg = agent_tok.clone();
    let started = std::time::Instant::now();
    let live_task = tokio::spawn(async move {
        client_bg
            .post(format!("{base_url}/p/stripe/v1/refunds"))
            .bearer_auth(&tok_bg)
            .header("Prefer", "wait=5")
            .body(r#"{"charge":"ch_live","amount":4200}"#)
            .send()
            .await
            .unwrap()
    });

    let live_id = h.wait_for_pending_approval().await;
    // 1st vote: still pending.
    let r1 = h
        .client
        .post(format!(
            "{}/admin/v1/approvals/{}/decision",
            h.base_url, live_id
        ))
        .bearer_auth(&finance_tok)
        .header("X-Admin-Token", &h.admin_token)
        .json(&json!({ "decision": "approved" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    // 2nd vote: quorum reached → wakes waiting HTTP call immediately!
    let r2 = h
        .client
        .post(format!(
            "{}/admin/v1/approvals/{}/decision",
            h.base_url, live_id
        ))
        .bearer_auth(&lead_tok)
        .header("X-Admin-Token", &h.admin_token)
        .json(&json!({ "decision": "approved" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);

    let live_resp = live_task.await.unwrap();
    assert_eq!(live_resp.status(), 200);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "live approval must wake immediately via Notify, not wait for timeout"
    );
    let jws = live_resp
        .headers()
        .get("x-keyden-receipt")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let claims =
        keyden_core::token::verify_receipt_with_jwks(&jws, &h.state.tokens.jwks()).unwrap();
    assert_eq!(claims["policy"]["decision"], "approval");
    let approvers = claims["approvals"][0]["approver_ids"].as_array().unwrap();
    assert_eq!(approvers.len(), 2);
    let up_body: serde_json::Value = live_resp.json().await.unwrap();
    assert_eq!(up_body["body"], r#"{"charge":"ch_live","amount":4200}"#);
}

#[tokio::test]
async fn live_wait_aborts_immediately_on_deny_or_kill_switch() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);
    let finance_tok = h.token_for("human:alice", PrincipalType::Human, &[("role", "finance")]);

    // 1. Live deny wakes immediately with 403 APPROVAL_DENIED.
    let base_url = h.base_url.clone();
    let client_bg = h.client.clone();
    let tok_bg = agent_tok.clone();
    let t0 = std::time::Instant::now();
    let deny_task = tokio::spawn(async move {
        client_bg
            .post(format!("{base_url}/p/stripe/v1/refunds"))
            .bearer_auth(&tok_bg)
            .header("Prefer", "wait=5")
            .body(r#"{"charge":"ch_deny"}"#)
            .send()
            .await
            .unwrap()
    });
    let deny_id = h.wait_for_pending_approval().await;
    let d = h
        .client
        .post(format!(
            "{}/admin/v1/approvals/{}/decision",
            h.base_url, deny_id
        ))
        .bearer_auth(&finance_tok)
        .header("X-Admin-Token", &h.admin_token)
        .json(&json!({ "decision": "denied", "note": "suspicious amount" }))
        .send()
        .await
        .unwrap();
    assert_eq!(d.status(), 200);
    let resp = deny_task.await.unwrap();
    assert_eq!(resp.status(), 403);
    assert!(t0.elapsed() < Duration::from_secs(3));
    let err: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "APPROVAL_DENIED");

    // 2. Kill switch mid-wait aborts immediately with 403 PRINCIPAL_DISABLED.
    let base_url = h.base_url.clone();
    let client_bg = h.client.clone();
    let tok_bg = agent_tok.clone();
    let t1 = std::time::Instant::now();
    let kill_task = tokio::spawn(async move {
        client_bg
            .post(format!("{base_url}/p/stripe/v1/refunds"))
            .bearer_auth(&tok_bg)
            .header("Prefer", "wait=5")
            .body(r#"{"charge":"ch_kill"}"#)
            .send()
            .await
            .unwrap()
    });
    let _ = h.wait_for_pending_approval().await;
    let dis = h
        .client
        .post(format!(
            "{}/admin/v1/principals/agent:support-bot/disable",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(dis.status(), 200);
    let resp = kill_task.await.unwrap();
    assert_eq!(resp.status(), 403);
    assert!(t1.elapsed() < Duration::from_secs(3));
    let err: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "PRINCIPAL_DISABLED");
}
