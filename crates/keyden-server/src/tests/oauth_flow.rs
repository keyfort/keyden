//! OAuth connect, refresh, inject, and fail-closed paths.

use super::*;

#[tokio::test]
async fn oauth_connect_refresh_inject_and_fail_closed() {
    let h = TestHarness::start().await;
    let agent_tok = h.token_for("agent:support-bot", PrincipalType::Agent, &[]);

    let listed: serde_json::Value = h
        .client
        .get(format!("{}/admin/v1/oauth", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let row = listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["service"] == "github-oauth")
        .unwrap();
    assert_eq!(row["status"], "not_connected");
    assert!(!listed.to_string().contains("oauth_access_live_token"));

    let denied = h
        .client
        .get(format!("{}/p/github-oauth/v1/customers/cus_1", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    let authz: serde_json::Value = h
        .client
        .get(format!(
            "{}/admin/v1/oauth/github-oauth/authorize",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let authorize_url = authz["authorize_url"].as_str().unwrap();
    assert!(authorize_url.contains("code_challenge="));
    let state = reqwest::Url::parse(authorize_url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let state_payload = state.split_once('.').unwrap().0;
    let decoded = String::from_utf8(
        base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            state_payload,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        !decoded.contains("\"cv\""),
        "PKCE verifier must not ride in state: {decoded}"
    );
    assert!(decoded.contains("\"provider\":\"github\""));
    let start_url = authz["start_url"].as_str().unwrap();
    assert!(start_url.contains("/oauth/start?state="));

    let no_cookie = h
        .client
        .get(format!(
            "{}/oauth/callback?code=test-code&state={}",
            h.base_url,
            urlencoding_for_test(&state)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(no_cookie.status(), 400);

    let start = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(start_url)
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), 307);
    let cookie = start
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    assert!(cookie.contains("keyden_oauth_state="));
    assert!(cookie.contains("HttpOnly"));

    let callback = h
        .client
        .get(format!(
            "{}/oauth/callback?code=test-code&state={}",
            h.base_url,
            urlencoding_for_test(&state)
        ))
        .header("Cookie", cookie.split(';').next().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), 200);
    let html = callback.text().await.unwrap();
    assert!(html.contains("OAuth connected"));
    assert!(!html.contains("oauth_access_live_token"));

    let listed: serde_json::Value = h
        .client
        .get(format!("{}/admin/v1/oauth", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let row = listed["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["service"] == "github-oauth")
        .unwrap();
    assert_eq!(row["status"], "connected");
    assert_eq!(row["account"], "octocat");
    assert!(!listed.to_string().contains("oauth_access_live_token"));
    assert!(!listed.to_string().contains("oauth_refresh_live_token"));

    let proxied = h
        .client
        .get(format!("{}/p/github-oauth/v1/customers/cus_1", h.base_url))
        .bearer_auth(&agent_tok)
        .header("Authorization", "Bearer attacker-token")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied.status(), 200);
    let body: serde_json::Value = proxied.json().await.unwrap();
    assert_eq!(body["authorization"], "[REDACTED]");
    assert!(!body.to_string().contains("oauth_access_live_token"));
    assert!(!body.to_string().contains("attacker-token"));

    let refreshed: serde_json::Value = h
        .client
        .post(format!(
            "{}/admin/v1/oauth/github-oauth/refresh",
            h.base_url
        ))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refreshed["refreshed"], true);

    let disconnected = h
        .client
        .delete(format!("{}/admin/v1/oauth/github-oauth", h.base_url))
        .header("X-Admin-Token", &h.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(disconnected.status(), 200);

    let denied = h
        .client
        .get(format!("{}/p/github-oauth/v1/customers/cus_1", h.base_url))
        .bearer_auth(&agent_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
}

fn urlencoding_for_test(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
