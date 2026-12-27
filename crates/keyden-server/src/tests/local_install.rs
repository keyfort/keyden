//! A local install end to end: separate identities, console sign-in,
//! adding a service, approving one exact request, and removing it.

use super::*;
use keyden_core::home::{KeydenHome, LocalCredentials};

struct Local {
    base: String,
    creds: LocalCredentials,
    upstream: u16,
    http: reqwest::Client,
    dir: PathBuf,
}

impl Drop for Local {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Local {
    async fn start() -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let app = Router::new().fallback(|headers: HeaderMap| async move {
            let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
            Json(json!({ "key_ok": key == Some("sk_demo_1234567890") }))
        });
        tokio::spawn(async move { axum::serve(upstream, app).await.unwrap() });

        let dir = std::env::temp_dir().join(format!("keyden-local-{}", uuid::Uuid::now_v7()));
        let home = KeydenHome::at(&dir);
        home.init().unwrap();
        let creds = LocalCredentials::load(&home.credentials()).unwrap();
        let config = Config {
            policy_dir: home.policies(),
            services_file: Some(home.services()),
            signing_key: Some(home.signing_key()),
            credentials: Some(creds.clone()),
            ..Config::for_test(&home.state())
        };
        let state = AppState::new(
            config,
            policy::load_policies(&home.policies()).unwrap(),
            ConnectorRegistry::new(vec![Box::new(MemoryConnector {
                secrets: Default::default(),
            })]),
            services::ServiceRegistry::default(),
            keyden_core::rbac::AdminRbacPolicy::empty(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(Arc::new(state));
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Self {
            base: format!("http://{addr}"),
            creds,
            upstream: upstream_port,
            http: reqwest::Client::new(),
            dir,
        }
    }

    fn operator(&self) -> &str {
        self.creds.operator.expose_str().unwrap()
    }

    fn agent(&self) -> &str {
        self.creds.agent.expose_str().unwrap()
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let mut req = self
            .http
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .header("idempotency-key", uuid::Uuid::now_v7().to_string());
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or_default())
    }

    async fn add_service(&self, dry_run: bool) -> serde_json::Value {
        let (status, body) = self
            .call(
                "POST",
                "/admin/v1/services",
                Some(self.operator()),
                Some(json!({
                    "name": "billing",
                    "upstream": format!("http://127.0.0.1:{}", self.upstream),
                    "header_name": "x-api-key",
                    "allow_private_ip": true,
                    "secret_ref": "static/billing",
                    "secret_value": "sk_demo_1234567890",
                    "starter_policy": true,
                    "dry_run": dry_run,
                })),
            )
            .await;
        assert_eq!(status, 200, "{body}");
        body
    }
}

#[tokio::test]
async fn callers_without_a_credential_are_rejected_on_loopback() {
    let l = Local::start().await;
    for (method, path) in [
        ("GET", "/v1/whoami"),
        ("POST", "/v1/token"),
        ("POST", "/v1/sessions"),
        ("GET", "/p/billing/v1/customers"),
        ("GET", "/admin/v1/stats"),
    ] {
        let (status, _) = l.call(method, path, None, None).await;
        assert_eq!(status, 401, "{method} {path}");
    }
    for path in ["/healthz", "/readyz", "/.well-known/jwks.json"] {
        assert_eq!(l.call("GET", path, None, None).await.0, 200, "{path}");
    }
    // The agent credential starts sessions and has no admin rights.
    assert_eq!(
        l.call("GET", "/admin/v1/stats", Some(l.agent()), None)
            .await
            .0,
        403
    );
    assert_eq!(
        l.call("GET", "/admin/v1/stats", Some(l.operator()), None)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn console_code_signs_in_once_and_only_for_the_operator() {
    let l = Local::start().await;
    assert_eq!(
        l.call("POST", "/v1/console/code", Some(l.agent()), None)
            .await
            .0,
        403
    );
    let (_, body) = l
        .call("POST", "/v1/console/code", Some(l.operator()), None)
        .await;
    let login = json!({ "code": body["code"] });
    let (status, session) = l
        .call("POST", "/v1/console/login", None, Some(login.clone()))
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        l.call("POST", "/v1/console/login", None, Some(login))
            .await
            .0,
        401
    );
    let token = session["token"].as_str().unwrap();
    // The console enables its buttons from this list.
    let (_, rbac) = l.call("GET", "/admin/v1/rbac", Some(token), None).await;
    assert_eq!(rbac["caller"]["effective_permissions"], json!(["*"]));
    assert_eq!(
        l.call("GET", "/admin/v1/stats", Some(token), None).await.0,
        200
    );
    l.call("DELETE", "/v1/console/session", Some(token), None)
        .await;
    assert_eq!(
        l.call("GET", "/admin/v1/stats", Some(token), None).await.0,
        401
    );
}

#[tokio::test]
async fn operator_approves_the_exact_request_an_agent_made() {
    let l = Local::start().await;
    let planned = l.add_service(true).await;
    assert_eq!(planned["policy"]["status"], "planned");
    assert!(!l.dir.join("policies/service-billing.yaml").exists());

    let added = l.add_service(false).await;
    assert_eq!(added["secret"], "stored");
    assert_eq!(added["policy"]["status"], "created");
    assert!(
        !added.to_string().contains("sk_demo"),
        "the key is write-only"
    );

    let (_, session) = l
        .call("POST", "/v1/sessions", Some(l.agent()), Some(json!({})))
        .await;
    let token = session["token"].as_str().unwrap().to_string();
    assert_eq!(
        session["run_plan"][0]["base_url_env"][0],
        "BILLING_BASE_URL"
    );

    let (status, body) = l
        .call("GET", "/p/billing/v1/customers", Some(&token), None)
        .await;
    assert_eq!((status, &body["key_ok"]), (200, &json!(true)), "{body}");
    assert_eq!(
        l.call("DELETE", "/p/billing/v1/customers/1", Some(&token), None)
            .await
            .0,
        403
    );

    let refund = l.call(
        "POST",
        "/p/billing/v1/refunds?reason=duplicate",
        Some(&token),
        Some(json!({ "amount": 4200 })),
    );
    let approve = async {
        for _ in 0..100 {
            let (_, list) = l
                .call(
                    "GET",
                    "/admin/v1/approvals?status=pending",
                    Some(l.operator()),
                    None,
                )
                .await;
            if let Some(a) = list["data"].as_array().and_then(|d| d.first()) {
                let id = a["id"].as_str().unwrap().to_string();
                let path = format!("/admin/v1/approvals/{id}/decision");
                let vote = json!({ "decision": "approved" });
                // Neither agent credential can decide.
                for t in [token.as_str(), l.agent()] {
                    let (status, _) = l.call("POST", &path, Some(t), Some(vote.clone())).await;
                    assert!(matches!(status, 401 | 403), "{status}");
                }
                let decided = l.call("POST", &path, Some(l.operator()), Some(vote)).await;
                return (a.clone(), decided);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no approval appeared");
    };
    let ((status, body), (seen, (decided, after))) = tokio::join!(refund, approve);
    assert_eq!((status, &body["key_ok"]), (200, &json!(true)), "{body}");
    assert_eq!(decided, 200, "{after}");
    assert_eq!(
        seen["bound_request"]["path"],
        "/v1/refunds?reason=duplicate"
    );
    let shown = &seen["bound_request"]["body"];
    assert_eq!(shown["text"], r#"{"amount":4200}"#);
    assert_eq!(
        crate::receipt::sha256_hex(shown["text"].as_str().unwrap().as_bytes()),
        seen["bound_request"]["body_sha256"].as_str().unwrap()
    );
    assert!(after["bound_request"].get("body").is_none());
    for file in ["state/approvals.json", "state/audit.jsonl"] {
        let text = std::fs::read_to_string(l.dir.join(file)).unwrap();
        // Not the number: a hash or a timestamp can contain its digits.
        assert!(!text.contains("amount"), "{file} kept the body");
        assert!(!text.contains("sk_demo"), "{file} holds the key");
    }

    let (status, removed) = l
        .call(
            "DELETE",
            "/admin/v1/services/billing?delete_secret=true",
            Some(l.operator()),
            None,
        )
        .await;
    assert_eq!(status, 200, "{removed}");
    assert_eq!(removed["policy"], "removed");
    assert_eq!(removed["secret_deleted"], true);
    assert_ne!(
        l.call("GET", "/p/billing/v1/customers", Some(&token), None)
            .await
            .0,
        200
    );
}

#[tokio::test]
async fn policy_edits_are_checked_before_they_are_written() {
    let l = Local::start().await;
    let put = |file: &'static str, content: &'static str| {
        l.call(
            "PUT",
            file,
            Some(l.operator()),
            Some(json!({ "content": content })),
        )
    };
    let path = "/admin/v1/policies/files/team.yaml";
    let good = "policyVersion: 1\nname: team\nrules: []\n";
    assert_eq!(put(path, good).await.0, 200);
    assert_eq!(
        put(path, "policyVersion: 9\nname: team\nrules: []\n")
            .await
            .0,
        422
    );
    assert_eq!(put(path, "not: [valid").await.0, 422);
    let misspelled = "policyVersion: 1\nname: team\nrules:\n  - name: r\n    effect: allow\n    \
         access: { secrets: [\"*\"], operations: [read], action: [\"GET a.test/ok\"] }\n";
    let (status, body) = put(path, misspelled).await;
    assert_eq!(status, 422);
    assert!(body.to_string().contains("unknown field `action`"));
    assert_eq!(
        put("/admin/v1/policies/files/..%2Fescape.yaml", good)
            .await
            .0,
        422
    );
    assert_eq!(
        std::fs::read_to_string(l.dir.join("policies/team.yaml")).unwrap(),
        good
    );
    // A bad file dropped on disk does not replace the running policy.
    let running = || async {
        l.call("GET", "/admin/v1/policies", Some(l.operator()), None)
            .await
            .1
    };
    let before = running().await;
    for bad in ["policyVersion: 9\nname: b\nrules: []\n", misspelled] {
        std::fs::write(l.dir.join("policies/bad.yaml"), bad).unwrap();
        let (status, _) = l
            .call(
                "POST",
                "/admin/v1/policies/reload",
                Some(l.operator()),
                None,
            )
            .await;
        assert_eq!(status, 422);
        assert_eq!(running().await, before);
    }
}
