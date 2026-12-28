//! Attacks that must fail. Each test is a hole found in an audit, written
//! from the attacker's side.

use super::*;
use keyden_core::home::LocalCredentials;
use std::sync::Mutex as StdMutex;

const KEY: &str = "sk_test_0123456789abcdef";

/// One request as the upstream received it.
#[derive(Clone, Debug)]
pub(super) struct Seen {
    pub(super) line: String,
    pub(super) headers: HeaderMap,
}

pub(super) struct Target {
    pub(super) base: String,
    pub(super) creds: LocalCredentials,
    seen: Arc<StdMutex<Vec<Seen>>>,
    pub(super) session: String,
    pub(super) http: reqwest::Client,
    pub(super) state: Arc<AppState>,
    dir: PathBuf,
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Target {
    /// `rules` is the YAML under `rules:`; `{host}` is the upstream host.
    pub(super) async fn start(rules: &str, credential: &str, upstream_up: bool) -> Self {
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        if upstream_up {
            let app = Router::new().fallback(
                move |method: axum::http::Method, uri: axum::http::Uri, headers: HeaderMap| {
                    let log = Arc::clone(&log);
                    async move {
                        log.lock().unwrap().push(Seen {
                            line: format!("{method} {uri}"),
                            headers,
                        });
                        // Two ways for an API to give no answer.
                        match uri.path() {
                            "/hang" => std::future::pending().await,
                            "/drop" => panic!("the test drops this connection"),
                            _ => "ok",
                        }
                    }
                },
            );
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        } else {
            drop(listener);
        }
        let dir = std::env::temp_dir().join(format!("keyden-sec-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy: policy::PolicyFile =
            serde_yaml::from_str(&format!("policyVersion: 1\nname: t\nrules:\n{rules}")).unwrap();
        assert_eq!(
            policy::lint(std::slice::from_ref(&policy)),
            Vec::<String>::new()
        );
        let services = services::ServiceRegistry::from_yaml_with(
            &format!(
                "services:\n  - name: api\n    upstream: http://127.0.0.1:{port}\n    secret_ref: static/api\n    approval_wait_secs: 0\n    credential: {credential}\n"
            ),
            egress::EgressPolicy::AllowPrivate,
            Duration::from_secs(5),
        )
        .unwrap();
        let creds = LocalCredentials::generate();
        let state = Arc::new(
            AppState::new(
                Config {
                    credentials: Some(creds.clone()),
                    ..Config::for_test(&dir)
                },
                vec![policy],
                ConnectorRegistry::new(vec![Box::new(MemoryConnector {
                    secrets: std::sync::Mutex::new([("api".to_string(), KEY.to_string())].into()),
                })]),
                services,
                keyden_core::rbac::AdminRbacPolicy::empty(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let http = reqwest::Client::new();
        let base = format!("http://{addr}");
        let created: serde_json::Value = http
            .post(format!("{base}/v1/sessions"))
            .bearer_auth(creds.agent.expose_str().unwrap())
            .header("idempotency-key", "s")
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            base,
            creds,
            seen,
            session: created["token"].as_str().unwrap().to_string(),
            http,
            state,
            dir,
        }
    }

    /// A call from inside the agent's session.
    pub(super) fn agent(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(
                method.parse().unwrap(),
                format!("{}/p/api{path}", self.base),
            )
            .header("x-keyden-token", &self.session)
    }

    pub(super) fn operator(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .bearer_auth(self.creds.operator.expose_str().unwrap())
    }

    pub(super) fn lines(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.line.clone())
            .collect()
    }

    pub(super) fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.join("audit.jsonl")).unwrap()
    }
}

pub(super) const BEARER: &str =
    "{type: header, name: Authorization, template: \"Bearer {secret}\"}";

pub(super) fn rule(name: &str, effect: &str, action: &str, extra: &str) -> String {
    let when_body = if extra.is_empty() {
        String::new()
    } else {
        format!(", body: {extra}")
    };
    let approval = if effect == "require_approval" {
        ", approvers: [\"role:operator\"], min_approvals: 1, ttl: 5m, approval_binding: exact_request"
    } else {
        ""
    };
    format!(
        "  - name: {name}\n    effect: {effect}\n    when: {{principal: {{type: agent}}{when_body}}}\n    access: {{secrets: [\"static/api\"], operations: [read], delivery: [proxy], actions: [\"{action}\"]{approval}}}\n"
    )
}

#[tokio::test]
async fn session_token_is_never_sent_to_the_upstream() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    assert_eq!(t.agent("GET", "/a").send().await.unwrap().status(), 200);
    let seen = t.seen.lock().unwrap()[0].clone();
    let leaked: Vec<_> = seen
        .headers
        .iter()
        .filter(|(k, v)| {
            k.as_str().starts_with("x-keyden") || v.to_str().is_ok_and(|v| v.contains("kd_"))
        })
        .collect();
    assert!(leaked.is_empty(), "leaked upstream: {leaked:?}");
}

#[tokio::test]
async fn a_read_cannot_be_turned_into_a_delete_by_a_header_or_query() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    for name in [
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override",
    ] {
        let status = t
            .agent("GET", "/a")
            .header(name, "DELETE")
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 400, "{name}");
    }
    assert_eq!(
        t.agent("GET", "/a?_method=DELETE")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert!(t.lines().is_empty(), "{:?}", t.lines());
}

#[tokio::test]
async fn a_failed_connection_does_not_reveal_a_query_credential() {
    let t = Target::start(
        &rule("r", "allow", "GET 127.0.0.1/*", ""),
        "{type: query, name: api_key}",
        false,
    )
    .await;
    let resp = t.agent("GET", "/a").send().await.unwrap();
    assert_eq!(resp.status(), 502);
    let body = resp.text().await.unwrap();
    assert!(!body.contains(KEY), "{body}");
}

#[tokio::test]
async fn respelling_a_path_does_not_avoid_a_rule() {
    let rules = rule("all", "allow", "POST 127.0.0.1/v1/*", "")
        + &rule("no-refunds", "deny", "POST 127.0.0.1/v1/refunds", "");
    let t = Target::start(&rules, BEARER, true).await;
    for path in [
        "/v1/refunds",
        "/v1/%72efunds",
        "/v1/%72%65funds",
        "/v1/refunds/",
        "/v1//refunds",
        "/v1/refunds;a=b",
        "/V1/Refunds",
    ] {
        let status = t.agent("POST", path).send().await.unwrap().status();
        assert_eq!(status, 403, "{path} reached the API: {:?}", t.lines());
    }
    assert_eq!(
        t.agent("POST", "/v1/charges")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn a_body_the_broker_cannot_read_does_not_avoid_a_body_rule() {
    let rules = rule("all", "allow", "POST 127.0.0.1/*", "")
        + &rule("large", "deny", "POST 127.0.0.1/*", "{amount: {gt: 10000}}");
    let t = Target::start(&rules, BEARER, true).await;
    let post = |ct: &'static str, body: &'static str| {
        t.agent("POST", "/refunds")
            .header("content-type", ct)
            .body(body)
            .send()
    };
    let json = "application/json";
    let form = "application/x-www-form-urlencoded";
    assert_eq!(post(json, r#"{"amount":500}"#).await.unwrap().status(), 200);
    assert_eq!(post(form, "amount=500").await.unwrap().status(), 200);
    for (ct, body) in [
        (json, r#"{"amount":99999}"#),
        (form, "amount=99999"),
        ("text/plain", r#" {"amount":99999}"#),
        (json, r#"{"amount":"99999"}"#),
        (json, r#"{"amount":99999"#),
        ("application/xml", "<amount>99999</amount>"),
        (form, "amount=5&amount=99999"),
    ] {
        let status = post(ct, body).await.unwrap().status();
        assert!(status == 403 || status == 400, "{ct} {body}: {status}");
    }
}

#[tokio::test]
async fn duplicate_json_keys_are_refused() {
    // The broker and the API could read different values, and an approver
    // would be shown only one of them.
    let t = Target::start(&rule("all", "allow", "POST 127.0.0.1/*", ""), BEARER, true).await;
    for body in [
        r#"{"amount":99999,"amount":1}"#,
        r#"{"a":{"b":1,"b":2}}"#,
        r#"[{"x":1,"\u0078":2}]"#,
    ] {
        let status = t
            .agent("POST", "/refunds")
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 400, "{body}");
    }
}

#[tokio::test]
async fn an_approval_covers_the_headers_that_change_a_request() {
    let t = Target::start(
        &rule("w", "require_approval", "POST 127.0.0.1/*", ""),
        BEARER,
        true,
    )
    .await;
    let post = |account: &'static str| {
        t.agent("POST", "/refunds")
            .header("stripe-account", account)
            .header("user-agent", format!("ua-{account}"))
            .json(&json!({"amount": 1}))
    };
    let held: serde_json::Value = post("acct_mine")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = held["error"]["details"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let list: serde_json::Value = t
        .operator("GET", "/admin/v1/approvals?status=pending")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        list["data"][0]["bound_request"]["headers"]["stripe-account"], "acct_mine",
        "the approver must see it: {list}"
    );
    t.operator("POST", &format!("/admin/v1/approvals/{id}/decision"))
        .json(&json!({"decision": "approved"}))
        .send()
        .await
        .unwrap();
    let replay = |account| post(account).header("x-keyden-approval-id", &id).send();
    assert_eq!(replay("acct_someone_else").await.unwrap().status(), 403);
    let answered = replay("acct_mine").await.unwrap();
    assert_eq!(answered.status(), 200);
    assert_eq!(answered.headers()["x-keyden-approval-id"], id.as_str());
    assert_eq!(
        replay("acct_mine").await.unwrap().status(),
        403,
        "single use"
    );
}

#[tokio::test]
async fn an_agent_cannot_choose_where_a_key_is_sent() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    let resp = t
        .http
        .post(format!("{}/v1/proxy", t.base))
        .bearer_auth(t.creds.agent.expose_str().unwrap())
        .header("idempotency-key", "x")
        .json(&json!({
            "secret_ref": "static/api",
            "upstream": {
                "scheme": "http", "host": "127.0.0.1",
                "credential": {"type": "query", "name": "q"}
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn a_stranger_on_github_cannot_get_an_identity() {
    // Any GitHub user can run a workflow and pick any audience, so the
    // exchange must stay off until the operator names their own accounts.
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    let resp = t
        .http
        .post(format!("{}/v1/token/github", t.base))
        .json(&json!({"github_token": "x.y.z"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn a_web_page_cannot_reach_the_local_broker_by_rebinding_dns() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    for path in ["/healthz", "/metrics", "/ui/"] {
        let status = t
            .http
            .get(format!("{}{path}", t.base))
            .header("host", "evil.example")
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 403, "{path}");
    }
}

#[tokio::test]
async fn failed_logins_are_audited_and_request_ids_are_bounded() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    let resp = t
        .http
        .get(format!("{}/v1/whoami", t.base))
        .bearer_auth("kd_op_wrongwrongwrongwrongwrongwrongwrong")
        .header("x-request-id", "A".repeat(4000))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(resp.headers()["x-request-id"].len() <= 64);
    let audit = t.audit();
    assert!(audit.contains("auth.failed"), "{audit}");
    assert!(!audit.contains("wrongwrong"));
}

#[tokio::test]
async fn nothing_is_sent_when_the_audit_log_cannot_be_written() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    assert_eq!(t.agent("GET", "/a").send().await.unwrap().status(), 200);
    t.state.audit.lock().await.fail_writes();
    assert_eq!(t.agent("GET", "/b").send().await.unwrap().status(), 503);
    assert_eq!(t.lines().len(), 1);
}

#[tokio::test]
async fn the_broker_can_prove_which_credential_and_port_it_has() {
    use sha2::Digest as _;
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    let nonce = "0123456789abcdef";
    let resp: serde_json::Value = t
        .http
        .post(format!("{}/v1/broker/proof", t.base))
        .json(&json!({"role": "operator", "nonce": nonce}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let digest = |s: &keyden_types::SecretValue| -> [u8; 32] {
        sha2::Sha256::digest(s.expose_str().unwrap()).into()
    };
    let port = t.state.config.bind.port();
    let proof = |d, port| keyden_core::home::broker_proof(&d, port, nonce);
    let got = resp["proof"].as_str().unwrap();
    assert_eq!(got, proof(digest(&t.creds.operator), port));
    // An agent cannot pass for the broker to the operator, and an answer
    // from a broker on another port does not count.
    assert_ne!(got, proof(digest(&t.creds.agent), port));
    assert_ne!(got, proof(digest(&t.creds.operator), port.wrapping_add(1)));
}

#[tokio::test]
async fn the_audit_api_starts_with_the_newest_event() {
    let t = Target::start(&rule("r", "allow", "GET 127.0.0.1/*", ""), BEARER, true).await;
    for path in ["/first", "/last"] {
        assert_eq!(t.agent("GET", path).send().await.unwrap().status(), 200);
    }
    let page = |query: String| {
        t.operator(
            "GET",
            &format!("/admin/v1/audit?event=secret.proxy&limit=1{query}"),
        )
        .send()
    };
    let one: serde_json::Value = page(String::new()).await.unwrap().json().await.unwrap();
    assert_eq!(one["data"][0]["extra"]["path"], "/last");
    let cursor = one["next_cursor"].as_str().unwrap();
    let two: serde_json::Value = page(format!("&starting_after={cursor}"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(two["data"][0]["extra"]["path"], "/first");
}
