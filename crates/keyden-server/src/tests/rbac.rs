//! Admin RBAC enforcement.

use super::*;

#[tokio::test]
async fn admin_rbac_enforces_least_privilege_attribution_kill_switch_and_reload() {
    let dir = std::env::temp_dir().join(format!("keyden-rbac-test-{}", uuid::Uuid::now_v7()));
    let policy_dir = dir.join("policies");
    std::fs::create_dir_all(&policy_dir).unwrap();
    let rbac_path = dir.join("admin-rbac.yaml");
    let policy_path = policy_dir.join("default.yaml");
    std::fs::write(
        &policy_path,
        r#"
policyVersion: 1
name: default
rules: []
"#,
    )
    .unwrap();
    std::fs::write(
        &rbac_path,
        r#"
version: "1"
bindings:
  - name: platform-lead
    match:
      principal_id: "spiffe://acme.corp/human/alice"
    roles: ["super_admin"]

  - name: secops-oncall
    match:
      issuer: "https://acme.okta.com/oauth2/default"
      group: "keyden-secops"
    require_mfa: true
    roles: ["security_responder"]

  - name: deny-contractors
    effect: deny
    match:
      issuer: "https://acme.okta.com/oauth2/default"
      group: "contractors"
    permissions: ["*"]

  - name: soc2-auditor
    match:
      issuer: "https://accounts.google.com"
      email: "auditor@firm.com"
    roles: ["auditor"]
"#,
    )
    .unwrap();

    let loaded_policies = policy::load_policies(&policy_dir).unwrap();
    let loaded_rbac = keyden_core::rbac::AdminRbacPolicy::load_file(&rbac_path).unwrap();
    let config = Config {
        admin_rbac_file: Some(rbac_path.clone()),
        policy_dir: policy_dir.clone(),
        ..Config::for_test(&dir)
    };

    let state = Arc::new(
        AppState::new(
            config.clone(),
            loaded_policies,
            ConnectorRegistry::new(vec![]),
            services::ServiceRegistry::default(),
            loaded_rbac,
        )
        .unwrap(),
    );

    let app = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let mk_tok = |id: &str, pt: PrincipalType, attrs: &[(&str, &str)]| {
        let p = Principal {
            id: id.into(),
            principal_type: pt,
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        };
        state.tokens.issue(&p).unwrap()
    };

    let alice_tok = mk_tok("spiffe://acme.corp/human/alice", PrincipalType::Human, &[]);
    let bob_tok = mk_tok(
        "oidc:acme.okta.com:bob@acme.com",
        PrincipalType::Human,
        &[
            ("issuer", "https://acme.okta.com/oauth2/default"),
            ("groups", r#"["engineering","keyden-secops"]"#),
            ("amr", r#"["pwd","hwk"]"#),
        ],
    );
    let bob_no_mfa_tok = mk_tok(
        "oidc:acme.okta.com:bob-nomfa@acme.com",
        PrincipalType::Human,
        &[
            ("issuer", "https://acme.okta.com/oauth2/default"),
            ("groups", r#"["keyden-secops"]"#),
            ("amr", r#"["pwd"]"#),
        ],
    );
    let contractor_tok = mk_tok(
        "oidc:acme.okta.com:eve@acme.com",
        PrincipalType::Human,
        &[
            ("issuer", "https://acme.okta.com/oauth2/default"),
            ("groups", r#"["keyden-secops","contractors"]"#),
            ("amr", r#"["pwd","mfa"]"#),
        ],
    );
    let auditor_tok = mk_tok(
        "oidc:accounts.google.com:auditor@firm.com",
        PrincipalType::Human,
        &[
            ("issuer", "https://accounts.google.com"),
            ("email", "auditor@firm.com"),
        ],
    );
    let carol_tok = mk_tok(
        "oidc:acme.okta.com:carol@acme.com",
        PrincipalType::Human,
        &[],
    );

    // 1. Plaintext DevFallback (no Bearer, no mTLS) MUST be 401.
    let r = client
        .get(format!("{base}/admin/v1/policies"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // 2. Explicit bogus X-Admin-Token MUST fail 401 even with super_admin Bearer JWT.
    let r = client
        .get(format!("{base}/admin/v1/policies"))
        .bearer_auth(&alice_tok)
        .header("X-Admin-Token", "wrong-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // 3. Scoped data-plane grant token MUST NOT grant /admin/v1/* access (403).
    let alice_principal = Principal {
        id: "spiffe://acme.corp/human/alice".into(),
        principal_type: PrincipalType::Human,
        attributes: Default::default(),
    };
    let grant_tok = state
        .tokens
        .issue_grant(
            &alice_principal,
            "static/prod/stripe",
            &["proxy".into()],
            300,
        )
        .unwrap();
    let r = client
        .get(format!("{base}/admin/v1/policies"))
        .bearer_auth(&grant_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // 4. Auditor can read policies + audit + rbac, but CANNOT reload policies (403).
    let r = client
        .get(format!("{base}/admin/v1/rbac"))
        .bearer_auth(&auditor_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let rbac_body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(rbac_body["static_token_enabled"], false);
    assert_eq!(rbac_body["caller"]["admin_auth"], "rbac");
    assert_eq!(
        rbac_body["caller"]["matching_bindings"],
        json!(["soc2-auditor"])
    );

    let r = client
        .post(format!("{base}/admin/v1/policies/reload"))
        .bearer_auth(&auditor_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // 5. Security responder (Bob, with MFA) CAN disable compromised agent, CANNOT reload policies.
    //    Without MFA (bob_no_mfa) or with explicit deny (contractor), access is 403!
    let r = client
        .post(format!(
            "{base}/admin/v1/principals/agent:compromised/disable"
        ))
        .bearer_auth(&bob_no_mfa_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let r = client
        .post(format!(
            "{base}/admin/v1/principals/agent:compromised/disable"
        ))
        .bearer_auth(&contractor_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let r = client
        .post(format!(
            "{base}/admin/v1/principals/agent:compromised/disable"
        ))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = client
        .post(format!("{base}/admin/v1/policies/reload"))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // 6. Kill-switched operator (Bob disabled by Alice) immediately loses admin access.
    let r = client
        .post(format!(
            "{base}/admin/v1/principals/oidc:acme.okta.com:bob@acme.com/disable"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = client
        .get(format!("{base}/admin/v1/audit"))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let disabled_body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(disabled_body["error"]["code"], "PRINCIPAL_DISABLED");

    // 7. Hot-reload RBAC: Carol starts denied (403), Alice updates file & reloads, Carol allowed!
    let r = client
        .get(format!("{base}/admin/v1/policies"))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    std::fs::write(
        &rbac_path,
        r#"
version: "1"
bindings:
  - name: platform-lead
    match:
      principal_id: "spiffe://acme.corp/human/alice"
    roles: ["super_admin"]
  - name: carol-policy-admin
    match:
      principal_id: "oidc:acme.okta.com:carol@acme.com"
    roles: ["policy_admin", "security_responder"]
"#,
    )
    .unwrap();
    // Auditor cannot reload RBAC.
    let r = client
        .post(format!("{base}/admin/v1/rbac/reload"))
        .bearer_auth(&auditor_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Alice (super_admin) reloads RBAC.
    let r = client
        .post(format!("{base}/admin/v1/rbac/reload"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // Carol now has policy_admin without a server restart.
    let r = client
        .post(format!("{base}/admin/v1/policies/reload"))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // 8. Verify operator attribution + admin.denied landed in the tamper-evident audit chain.
    let audit_text = std::fs::read_to_string(&config.audit_log).unwrap();
    let events: Vec<AuditEvent> = audit_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert!(events.iter().any(|ev| {
        ev.event == "principal.disabled"
            && ev.principal_id.as_deref() == Some("oidc:acme.okta.com:bob@acme.com")
            && ev.extra.get("admin_auth").map(String::as_str) == Some("rbac")
            && ev.extra.get("rbac_binding").map(String::as_str) == Some("secops-oncall")
    }));
    assert!(events.iter().any(|ev| {
        ev.event == "admin.denied"
            && ev.principal_id.as_deref() == Some("oidc:accounts.google.com:auditor@firm.com")
            && ev.extra.get("permission").map(String::as_str) == Some("policies:write")
    }));
    assert!(events.iter().any(|ev| {
        ev.event == "admin.rbac.reload"
            && ev.principal_id.as_deref() == Some("spiffe://acme.corp/human/alice")
    }));
    // Break-glass takes two operators, each signed in as themself.
    let ask = client
        .post(format!("{base}/admin/v1/breakglass"))
        .bearer_auth(&alice_tok)
        .json(&json!({
            "principal_id": "agent:oncall",
            "secret_ref": "static/prod",
            "justification": "INC-1",
            "second_approver": "somebody-i-made-up",
        }));
    let resp = ask.try_clone().unwrap().send().await.unwrap();
    assert_eq!(resp.status(), 403, "policy denies this, so nobody can");
    *state.policies.write().unwrap() = vec![serde_yaml::from_str(
        r#"
policyVersion: 1
name: oncall
rules:
  - name: oncall
    effect: require_approval
    when: { principal: { type: workload } }
    access: { secrets: ["static/prod"], operations: ["read"], approvers: ["role:lead"] }
"#,
    )
    .unwrap()];
    let asked: serde_json::Value = ask.send().await.unwrap().json().await.unwrap();
    assert!(asked["grant_token"].is_null(), "{asked}");
    let confirm = |token: &str| {
        client
            .post(format!(
                "{base}/admin/v1/breakglass/{}/confirm",
                asked["id"].as_str().unwrap()
            ))
            .bearer_auth(token)
            .send()
    };
    assert_eq!(confirm(&alice_tok).await.unwrap().status(), 403);
    assert_eq!(confirm(&bob_tok).await.unwrap().status(), 403);
    let granted = confirm(&carol_tok).await.unwrap();
    assert_eq!(granted.status(), 200);
    let granted: serde_json::Value = granted.json().await.unwrap();
    assert!(granted["grant_token"].is_string());
    assert_eq!(
        confirm(&carol_tok).await.unwrap().status(),
        404,
        "used once"
    );
}
