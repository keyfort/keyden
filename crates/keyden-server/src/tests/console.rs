//! Embedded console assets and agent state.

use super::*;

#[tokio::test]
async fn embedded_web_console_and_agents_disabled_state_e2e() {
    let dir = std::env::temp_dir().join(format!("keyden-ui-e2e-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();

    let config = Config {
        admin_token: Some("ui-admin-secret".into()),
        proxy_timeout: Duration::from_secs(5),
        ..Config::for_test(&dir)
    };

    let state = Arc::new(
        AppState::new(
            config.clone(),
            vec![],
            ConnectorRegistry::new(vec![]),
            services::ServiceRegistry::default(),
            keyden_core::rbac::AdminRbacPolicy::empty(),
        )
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    // 1. /ui redirects 308 -> /ui/ without auth
    let r_redir = no_redirect.get(format!("{base}/ui")).send().await.unwrap();
    assert_eq!(r_redir.status(), 308);
    assert_eq!(r_redir.headers().get("location").unwrap(), "/ui/");

    // 2. /ui/ serves index.html with strict CSP + security headers
    let r_idx = no_redirect.get(format!("{base}/ui/")).send().await.unwrap();
    assert_eq!(r_idx.status(), 200);
    assert!(r_idx
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    assert_eq!(r_idx.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        r_idx.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        r_idx.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert_eq!(r_idx.headers().get("cache-control").unwrap(), "no-cache");
    let csp = r_idx
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    let html = r_idx.text().await.unwrap();
    assert!(html.contains("<div id=\"root\">"));

    // 3. SPA client route falls back to index.html; missing static asset returns 404
    let r_spa = no_redirect
        .get(format!("{base}/ui/approvals"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_spa.status(), 200);
    assert!(r_spa.text().await.unwrap().contains("<div id=\"root\">"));

    let r_missing = no_redirect
        .get(format!("{base}/ui/assets/missing-bundle.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status(), 404);

    // 4. /admin/v1/agents surfaces live disabled=true/false status
    let r_dis = no_redirect
        .post(format!(
            "{base}/admin/v1/principals/agent-kill-test/disable"
        ))
        .header("x-admin-token", "ui-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r_dis.status(), 200);

    let r_agents = no_redirect
        .get(format!("{base}/admin/v1/agents"))
        .header("x-admin-token", "ui-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r_agents.status(), 200);
    let agents_json: serde_json::Value = r_agents.json().await.unwrap();
    let entry = agents_json["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "agent-kill-test")
        .expect("disabled principal should appear in /admin/v1/agents");
    assert_eq!(entry["disabled"], true);

    let r_en = no_redirect
        .post(format!("{base}/admin/v1/principals/agent-kill-test/enable"))
        .header("x-admin-token", "ui-admin-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r_en.status(), 200);

    let _ = std::fs::remove_dir_all(&dir);
}
