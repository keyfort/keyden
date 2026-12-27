//! `/p/{service}` injection, stripping, quotas, and SSRF guards.

use super::*;

#[tokio::test]
async fn service_gateway_injects_strips_headers_signs_receipt_and_blocks_traversal() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    // 1. Allowed GET /p/stripe/v1/customers/cus_123?limit=5
    let resp = h
        .client
        .get(format!(
            "{}/p/stripe/v1/customers/cus_123?limit=5",
            h.base_url
        ))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let receipt_jws = resp
        .headers()
        .get("x-keyden-receipt")
        .expect("X-Keyden-Receipt missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(receipt_jws, "spoofed-by-upstream");

    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["method"], "GET");
    assert_eq!(body["path"], "/v1/customers/cus_123");
    assert_eq!(body["query"], "limit=5");
    // The upstream received the injected credential (that's what it
    // echoed), but response scrubbing redacts it before it reaches
    // the agent — the secret must never come back over the wire.
    assert_eq!(body["authorization"], "[REDACTED]");

    // Offline receipt verification against /.well-known/jwks.json
    let jwks: serde_json::Value = h
        .client
        .get(format!("{}/.well-known/jwks.json", h.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let claims = keyden_core::token::verify_receipt_with_jwks(&receipt_jws, &jwks).unwrap();
    assert_eq!(claims["service"], "stripe");
    assert_eq!(claims["principal"]["id"], "agent:support-bot");
    assert_eq!(claims["policy"]["decision"], "allow");
    assert_eq!(claims["upstream"]["status"], 200);
    assert!(claims["audit"]["event_hash"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    // Receipt can never be replayed as a bearer token.
    assert!(h.state.tokens.verify_scoped(&receipt_jws).is_err());

    // 2. Header smuggling prevention: caller-supplied X-Api-Key must be overwritten.
    let resp = h
        .client
        .get(format!("{}/p/custom/v1/customers/cus_1", h.base_url))
        .bearer_auth(&agent_tok)
        .header("X-Api-Key", "attacker-smuggled-key")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    // Injected credential reached upstream but is scrubbed from the
    // response — never echoed back to the agent.
    assert_eq!(body["x_api_key"], "[REDACTED]");

    let hits_before_denied = h.upstream_hits.load(std::sync::atomic::Ordering::SeqCst);

    // 3. DELETE is denied by action policy; upstream is never contacted.
    let resp = h
        .client
        .delete(format!("{}/p/stripe/v1/customers/cus_123", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // 4. Raw `%2e%2e` path traversal (attacker using `curl --path-as-is`
    // without client-side URL normalization) is rejected with 400 before
    // policy eval, and raw `..` is likewise rejected.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = h.base_url.strip_prefix("http://").unwrap();
        for bad_path in [
            "/p/stripe/v1/customers/%2e%2e/payouts",
            "/p/stripe/v1/customers/../payouts",
        ] {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let raw_req = format!(
                    "GET {bad_path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {agent_tok}\r\nConnection: close\r\n\r\n"
                );
            stream.write_all(raw_req.as_bytes()).await.unwrap();
            let mut resp_buf = Vec::new();
            stream.read_to_end(&mut resp_buf).await.unwrap();
            let head = String::from_utf8_lossy(&resp_buf);
            assert!(
                head.starts_with("HTTP/1.1 400 "),
                "expected 400 for raw traversal '{bad_path}', got: {}",
                head.lines().next().unwrap_or("")
            );
        }
    }

    assert_eq!(
        h.upstream_hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_before_denied,
        "denied/malformed requests must never reach upstream"
    );

    // 5. Admin service listing exposes metadata only (never secrets).
    let svc_list: serde_json::Value = h
        .client
        .get(format!("{}/admin/v1/services", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(svc_list["data"].as_array().unwrap().len(), 5);
    assert!(!svc_list.to_string().contains("sk_live_secret_999"));
    assert!(!svc_list.to_string().contains("session_secret_abc123"));
    assert!(!svc_list.to_string().contains("multi_key_abcdef"));
}

#[tokio::test]
async fn service_gateway_injects_cookie_headers_and_extra_headers() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    // Cookie credential: documented {name,value} secret, caller Cookie
    // stripped, extra_headers attached, echoed secret scrubbed.
    let resp = h
        .client
        .get(format!("{}/p/webapp/v1/customers/cus_1", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Cookie", "sid=attacker-cookie")
        .header("X-Org-Id", "attacker-org")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["cookie"], "[REDACTED]");
    assert_eq!(body["x_org_id"], "acme");
    assert!(!body.to_string().contains("session_secret_abc123"));
    assert!(!body.to_string().contains("attacker-cookie"));

    // Multi-header credential: both stored headers injected, caller
    // collision stripped, echoed values scrubbed.
    let resp = h
        .client
        .get(format!("{}/p/multi/v1/customers/cus_1", h.base_url))
        .bearer_auth(&agent_tok)
        .header("X-Api-Key", "attacker-key")
        .header("X-Tenant", "attacker-tenant")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["x_api_key"], "[REDACTED]");
    assert_eq!(body["x_tenant"], "[REDACTED]");
    assert!(!body.to_string().contains("multi_key_abcdef"));
    assert!(!body.to_string().contains("tenant_secret_xyz"));
    assert!(!body.to_string().contains("attacker-key"));
}

#[tokio::test]
async fn service_gateway_disables_redirects_and_forces_identity_encoding() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    // 1. Upstream returns 302 → broker MUST NOT follow it (returns raw 302).
    let no_redir_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let before = h.upstream_hits.load(std::sync::atomic::Ordering::SeqCst);
    let resp = no_redir_client
        .get(format!("{}/p/stripe/v1/customers/redirect", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:1/exfil")
    );
    // Exactly one upstream hit (never followed the Location).
    assert_eq!(
        h.upstream_hits.load(std::sync::atomic::Ordering::SeqCst),
        before + 1
    );

    // 2. Caller sends `Accept-Encoding: gzip, br` → broker strips it and
    //    forces `Accept-Encoding: identity` so upstream never compresses
    //    echoed secrets past the literal credential scrubber.
    let resp = h
        .client
        .get(format!("{}/p/stripe/v1/customers/cus_enc", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Accept-Encoding", "gzip, deflate, br")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["accept_encoding"], "identity");
}

#[tokio::test]
async fn action_quotas_enforced_across_service_and_proxy_and_imds_blocked() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    // Extract upstream port from the configured stripe service.
    let up_port: u16 = {
        let resp = h
            .client
            .get(format!("{}/admin/v1/services", h.base_url))
            .header("X-Admin-Token", &h.admin_token)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = resp.json().await.unwrap();
        let up = v["data"][0]["upstream"].as_str().unwrap();
        reqwest::Url::parse(up).unwrap().port().unwrap()
    };

    // 1. Call 1 via `/p/stripe/v1/limited/a` succeeds (1/2 used).
    let r1 = h
        .client
        .get(format!("{}/p/stripe/v1/limited/a", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    // 2. Call 2 via `POST /v1/proxy` hits the SAME rule-scoped quota (2/2 used).
    let r2 = h
            .client
            .post(format!("{}/v1/proxy", h.base_url))
            .bearer_auth(&agent_tok)
            .header("Idempotency-Key", "quota-proxy-1")
            .json(&json!({
                "secret_ref": "static/prod/stripe",
                "method": "GET",
                "upstream": {
                    "scheme": "http",
                    "host": "127.0.0.1",
                    "port": up_port,
                    "path": "/v1/limited/b",
                    "credential": { "type": "header", "name": "Authorization", "template": "Bearer {secret}" }
                }
            }))
            .send()
            .await
            .unwrap();
    assert_eq!(r2.status(), 200);

    // 3. Call 3 via `POST /v1/proxy` MUST be 429 RATE_LIMITED with Retry-After!
    let r3 = h
            .client
            .post(format!("{}/v1/proxy", h.base_url))
            .bearer_auth(&agent_tok)
            .header("Idempotency-Key", "quota-proxy-2")
            .json(&json!({
                "secret_ref": "static/prod/stripe",
                "method": "GET",
                "upstream": {
                    "scheme": "http",
                    "host": "127.0.0.1",
                    "port": up_port,
                    "path": "/v1/limited/c",
                    "credential": { "type": "header", "name": "Authorization", "template": "Bearer {secret}" }
                }
            }))
            .send()
            .await
            .unwrap();
    assert_eq!(r3.status(), 429);
    assert!(r3.headers().get("retry-after").is_some());

    // 4. Call 4 via `/p/stripe/v1/limited/d` ALSO returns 429 + Retry-After + signed receipt.
    let r4 = h
        .client
        .get(format!("{}/p/stripe/v1/limited/d", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 429);
    assert!(r4.headers().get("retry-after").is_some());
    let body4: serde_json::Value = r4.json().await.unwrap();
    assert_eq!(body4["error"]["code"], "RATE_LIMITED");
    assert!(body4["error"]["details"]["receipt"].is_string());

    // 5. Cloud metadata IP (169.254.169.254) is ALWAYS blocked on `/v1/proxy`
    //    even when the policy explicitly listed it AND allow_private_egress = true.
    let imds = h
            .client
            .post(format!("{}/v1/proxy", h.base_url))
            .bearer_auth(&agent_tok)
            .header("Idempotency-Key", "imds-blocked-1")
            .json(&json!({
                "secret_ref": "static/prod/stripe",
                "method": "GET",
                "upstream": {
                    "scheme": "http",
                    "host": "169.254.169.254",
                    "path": "/latest/meta-data/",
                    "credential": { "type": "header", "name": "Authorization", "template": "Bearer {secret}" }
                }
            }))
            .send()
            .await
            .unwrap();
    assert_eq!(imds.status(), 403);
    let imds_body: serde_json::Value = imds.json().await.unwrap();
    assert_eq!(imds_body["error"]["code"], "PERMISSION_DENIED");
}
