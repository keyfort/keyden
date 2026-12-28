//! Every call that was sent has a record, whatever happens on the way.

use super::security::{rule, Target, BEARER};
use super::*;
use keyden_core::receipt::{differences, RequestParts};
use serde_json::Value;

impl Target {
    /// Audit entries for calls: about to be sent, and ended.
    fn calls(&self) -> Vec<Value> {
        self.audit()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|e| e["event"] == "secret.proxy" || e["event"] == "secret.proxy.started")
            .collect()
    }

    fn verify(&self, jws: &Value) -> Value {
        let jws = jws.as_str().expect("a receipt");
        keyden_core::token::verify_receipt_with_jwks(jws, &self.state.tokens.jwks()).unwrap()
    }

    async fn query(&self, filter: &str) -> Vec<Value> {
        let resp = self
            .operator("GET", &format!("/admin/v1/audit?{filter}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        body["data"].as_array().unwrap().clone()
    }

    async fn wait_for_calls(&self, count: usize) -> Vec<Value> {
        for _ in 0..100 {
            let calls = self.calls();
            if calls.len() >= count {
                return calls;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("expected {count} entries, got {:?}", self.calls());
    }
}

fn allow_all() -> String {
    rule("r", "allow", "* 127.0.0.1/*", "")
}

#[tokio::test]
async fn a_receipt_describes_the_whole_request_without_its_values() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    let resp = t
        .agent("POST", "/v1/refunds?expand=charge")
        .header("Stripe-Account", "acct_private")
        .header("content-type", "application/json")
        .header("user-agent", "incidental")
        .body("{\"amount\":1}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let jws = resp.headers()["x-keyden-receipt"].to_str().unwrap();
    let claims = t.verify(&json!(jws));

    let headers = claims["request"]["headers"].as_object().unwrap();
    let names: Vec<&String> = headers.keys().collect();
    assert_eq!(names, ["content-type", "stripe-account"]);
    assert!(!claims.to_string().contains("acct_private"));
    assert!(!claims.to_string().contains("expand"));

    let sent = [("stripe-account".to_string(), "acct_private".to_string())];
    let parts = RequestParts {
        query: Some("expand=charge"),
        body: Some(b"{\"amount\":1}"),
        headers: &sent,
    };
    assert_eq!(differences(&claims, &parts), Vec::<String>::new());

    // The log names the call before it was sent, and links the outcome.
    let calls = t.calls();
    assert_eq!(calls.len(), 2);
    let (started, ended) = (&calls[0], &calls[1]);
    assert_eq!(started["event"], "secret.proxy.started");
    assert_eq!(started["matched_rule"], "r");
    assert_eq!(started["extra"]["path"], "/v1/refunds");
    assert_eq!(
        started["extra"]["request_hash"],
        claims["request"]["request_hash"]
    );
    assert_eq!(ended["extra"]["started_hash"], started["hash"]);
    assert_eq!(ended["extra"]["outcome"], "answered");
    assert_eq!(ended["extra"]["status"], "200");
    assert_eq!(claims["audit"]["started_hash"], started["hash"]);
    assert_eq!(claims["audit"]["event_hash"], ended["hash"]);
}

#[tokio::test]
async fn a_call_without_an_answer_has_a_receipt_that_says_so() {
    // The API takes the request and then breaks off.
    let t = Target::start(&allow_all(), BEARER, true).await;
    let resp = t.agent("POST", "/drop").send().await.unwrap();
    assert_eq!(resp.status(), 502);
    let body: Value = resp.json().await.unwrap();
    let details = &body["error"]["details"];
    assert_eq!(details["outcome"], "unknown");
    let claims = t.verify(&details["receipt"]);
    assert_eq!(claims["upstream"]["outcome"], "unknown");
    assert_eq!(claims["upstream"]["status"], Value::Null);
    assert_eq!(t.query("outcome=unknown").await.len(), 1);

    // Nothing listens there, so nothing was sent.
    let t = Target::start(&allow_all(), BEARER, false).await;
    let resp = t.agent("POST", "/a").send().await.unwrap();
    assert_eq!(resp.status(), 502);
    let body: Value = resp.json().await.unwrap();
    let claims = t.verify(&body["error"]["details"]["receipt"]);
    assert_eq!(claims["upstream"]["outcome"], "not_sent");
    assert_eq!(t.query("outcome=unknown").await.len(), 0);
    assert_eq!(t.query("outcome=not_sent").await.len(), 1);
}

#[tokio::test]
async fn a_caller_that_leaves_does_not_hide_the_call() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    let call = tokio::spawn(t.agent("POST", "/hang").send());
    t.wait_for_calls(1).await;
    let open = t.query("outcome=open").await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["extra"]["path"], "/hang");

    call.abort();
    let calls = t.wait_for_calls(2).await;
    assert_eq!(calls[1]["extra"]["outcome"], "unknown");
    let reason = calls[1]["extra"]["reason"].as_str().unwrap();
    assert!(reason.contains("disconnected"), "{reason}");
    assert_eq!(t.query("outcome=open").await.len(), 0);
}

#[tokio::test]
async fn a_restart_closes_the_calls_that_were_open() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    assert_eq!(t.agent("GET", "/a").send().await.unwrap().status(), 200);
    let call = tokio::spawn(t.agent("POST", "/hang").send());
    let started = t.wait_for_calls(3).await.pop().unwrap();

    // What the next start does with the log as it is now.
    services::close_interrupted(&t.state).await.unwrap();
    let ended = t.calls().pop().unwrap();
    assert_eq!(ended["event"], "secret.proxy");
    assert_eq!(ended["extra"]["started_hash"], started["hash"]);
    assert_eq!(ended["extra"]["outcome"], "unknown");
    assert_eq!(ended["extra"]["method"], "POST");
    assert_eq!(ended["extra"]["path"], "/hang");
    assert_eq!(ended["request_id"], started["request_id"]);
    assert!(ended["extra"]["reason"]
        .as_str()
        .unwrap()
        .contains("stopped"));

    // Once is enough.
    services::close_interrupted(&t.state).await.unwrap();
    assert_eq!(t.calls().len(), 4);
    keyden_core::audit_log::verify_file(&t.state.config.audit_log).unwrap();
    call.abort();
}

#[tokio::test]
async fn a_call_that_cannot_be_recorded_is_not_sent() {
    let rules = rule("w", "require_approval", "POST 127.0.0.1/*", "");
    let t = Target::start(&rules, BEARER, true).await;
    // The log fails while someone decides, after the request was let in.
    let call = tokio::spawn(t.agent("POST", "/a").header("prefer", "wait=5").send());
    let id = loop {
        let store = t.state.approvals.lock().await;
        let pending = store
            .list(Some(keyden_core::approvals::ApprovalStatus::Pending))
            .first()
            .map(|a| a.id.clone());
        drop(store);
        match pending {
            Some(id) => break id,
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    t.state.audit.lock().await.fail_writes();
    t.state.approvals.lock().await.get_mut(&id).unwrap().status =
        keyden_core::approvals::ApprovalStatus::Approved;
    t.state.approval_notify.notify_waiters();

    let resp = call.await.unwrap().unwrap();
    assert_eq!(resp.status(), 503);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "AUDIT_UNAVAILABLE");
    assert!(t.lines().is_empty());
}

#[tokio::test]
async fn a_missing_receipt_is_in_the_audit_log() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    let mut event = AuditEvent::new("receipt.failed");
    event.set("call_hash", "abc").set("reason", "no key");
    receipt::record_failure(&t.state, event).await;
    let found = t.query("event=receipt.failed").await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["extra"]["call_hash"], "abc");
}

#[tokio::test]
async fn an_audit_query_rejects_an_unknown_outcome_filter() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    let resp = t
        .operator("GET", "/admin/v1/audit?outcome=lost")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

/// A byte and the text that shows it are different values.
#[test]
fn header_bytes_and_their_description_do_not_collide() {
    let hash = |value: &[u8]| {
        let mut headers = HeaderMap::new();
        headers.insert("x-tag", HeaderValue::from_bytes(value).unwrap());
        let covered = services::forward::covered_headers(&headers);
        receipt::sha256_hex(&covered["x-tag"])
    };
    assert_ne!(hash(b"\xe9"), hash(b"0xe9"));
}

#[tokio::test]
async fn refused_and_held_calls_are_found_by_decision_and_secret() {
    let rules = [
        rule("reads", "allow", "GET 127.0.0.1/*", ""),
        rule("writes", "require_approval", "POST 127.0.0.1/*", ""),
        rule("deletes", "deny", "DELETE 127.0.0.1/*", ""),
    ]
    .concat();
    let t = Target::start(&rules, BEARER, true).await;
    for (method, status) in [("GET", 200), ("POST", 403), ("DELETE", 403)] {
        let resp = t
            .agent(method, "/a")
            .header("prefer", "wait=1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), status, "{method}");
    }

    for (decision, matched) in [("deny", "deletes"), ("require_approval", "writes")] {
        let found = t.query(&format!("decision={decision}")).await;
        assert_eq!(found.len(), 1, "{decision}: {found:?}");
        assert_eq!(found[0]["event"], "secret.proxy.denied");
        assert_eq!(found[0]["decision"], decision);
        assert_eq!(found[0]["matched_rule"], matched);
        assert_eq!(found[0]["secret_ref"], "static/api");
        // The entry says what was refused, not only that something was.
        assert_eq!(found[0]["extra"]["service"], "api");
        assert_eq!(found[0]["extra"]["path"], "/a");
    }
    let refused = t
        .query("event=secret.proxy.denied&secret_ref=static/api")
        .await;
    assert_eq!(refused.len(), 2);
    let allowed = t.query("decision=allow").await;
    assert!(allowed.iter().all(|e| e["matched_rule"] == "reads"));
    assert!(!allowed.is_empty());
}

#[tokio::test]
async fn a_check_gives_the_answer_that_the_call_would_get() {
    let rules =
        rule("reads", "allow", "GET 127.0.0.1/*", "") + "egress: {allow: [\"example.com\"]}\n";
    let t = Target::start(&rules, BEARER, true).await;
    let resp = t
        .http
        .post(format!("{}/v1/check", t.base))
        .header("x-keyden-token", &t.session)
        .json(&json!({ "service": "api", "method": "GET", "path": "/a" }))
        .send()
        .await
        .unwrap();
    let check: Value = resp.json().await.unwrap();
    assert_eq!(check["decision"], "deny", "{check}");
    assert!(check["reason"].as_str().unwrap().contains("egress"));

    assert_eq!(t.agent("GET", "/a").send().await.unwrap().status(), 403);
    // Only the call counts, and it counts as refused.
    let metrics = t.state.metrics.render(0);
    assert!(metrics.contains("keyden_secret_requests_total{decision=\"deny\",op=\"proxy\"} 1"));
    assert!(!metrics.contains("keyden_secret_requests_total{decision=\"allow\""));
}

#[tokio::test]
async fn plain_requests_can_be_left_out_of_a_query() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    assert_eq!(t.agent("GET", "/a").send().await.unwrap().status(), 200);
    assert!(!t.query("event=http.request").await.is_empty());
    let rest = t.query("exclude_event=http.request").await;
    assert!(!rest.is_empty());
    assert!(rest.iter().all(|e| e["event"] != "http.request"));
}

#[tokio::test]
async fn a_search_says_when_it_could_not_look() {
    let t = Target::start(&allow_all(), BEARER, true).await;
    let log = t.state.config.audit_log.clone();
    let search = || async {
        t.operator("GET", "/admin/v1/audit?decision=deny")
            .send()
            .await
            .unwrap()
    };
    let mut text = std::fs::read(&log).unwrap();
    text.extend_from_slice(b"damaged \xff\n");
    std::fs::write(&log, text).unwrap();
    let body: Value = search().await.json().await.unwrap();
    assert_eq!(body["unreadable_entries"], 1);

    // A directory in its place cannot be read, whoever runs the test.
    std::fs::remove_file(&log).unwrap();
    std::fs::create_dir(&log).unwrap();
    assert_eq!(search().await.status(), 500);
}

#[tokio::test]
async fn each_agent_has_its_own_identity() {
    // Only the agent named `claude` may read.
    let rules = rule("reads", "allow", "GET 127.0.0.1/*", "").replace(
        "{type: agent}",
        "{type: agent, attributes: {agent: [\"claude\"]}}",
    );
    let t = &Target::start(&rules, BEARER, true).await;
    let start = &|credential: String, agent: &str| {
        t.http
            .post(format!("{}/v1/sessions", t.base))
            .bearer_auth(credential)
            .header("idempotency-key", uuid::Uuid::now_v7().to_string())
            .json(&json!({ "agent": agent }))
            .send()
    };
    let agent = &|| t.creds.agent.expose_str().unwrap().to_string();
    let session = |agent_name: &'static str| async move {
        let body: Value = start(agent(), agent_name)
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        body["token"].as_str().unwrap().to_string()
    };
    let (claude, codex) = (session("claude").await, session("codex").await);
    let get = |token: String| async move {
        let url = format!("{}/p/api/a", t.base);
        let call = t.http.get(url).header("x-keyden-token", token);
        call.send().await.unwrap().status()
    };
    assert_eq!(get(claude.clone()).await, 200);
    assert_eq!(get(codex.clone()).await, 403);
    assert_eq!(
        t.query("principal_id=agent:local%23codex&decision=deny")
            .await
            .len(),
        1
    );
    assert_eq!(
        t.query("principal_id=agent:local&decision=deny")
            .await
            .len(),
        1
    );

    // Stopping one agent leaves the others alone. Stopping who started them
    // stops all.
    let set = |id: &'static str, verb: &'static str| {
        t.operator("POST", &format!("/admin/v1/principals/{id}/{verb}"))
            .json(&json!({}))
            .send()
    };
    set("agent:local%23codex", "disable").await.unwrap();
    assert_eq!(get(claude.clone()).await, 200);
    set("agent:local", "disable").await.unwrap();
    assert_eq!(get(claude.clone()).await, 403);
    set("agent:local", "enable").await.unwrap();
    assert_eq!(get(claude).await, 200);

    assert_eq!(start(agent(), "a#b").await.unwrap().status(), 422);
    let operator = t.creds.operator.expose_str().unwrap().to_string();
    assert_eq!(start(operator, "claude").await.unwrap().status(), 400);
}

#[tokio::test]
async fn an_approved_request_runs_once_when_it_is_sent_again() {
    let rules = rule("w", "require_approval", "POST 127.0.0.1/*", "");
    let t = Target::start(&rules, BEARER, true).await;
    let send = |body: &'static str| t.agent("POST", "/pay").body(body).send();

    // Nobody decided while the agent was connected.
    let held: Value = send("a=1").await.unwrap().json().await.unwrap();
    assert_eq!(held["error"]["code"], "APPROVAL_REQUIRED");
    let id = held["error"]["details"]["approval_id"].as_str().unwrap();
    let again: Value = send("a=1").await.unwrap().json().await.unwrap();
    assert_eq!(again["error"]["details"]["approval_id"], id);

    t.operator("POST", &format!("/admin/v1/approvals/{id}/decision"))
        .json(&json!({"decision": "approved"}))
        .send()
        .await
        .unwrap();
    assert_eq!(send("a=2").await.unwrap().status(), 403, "another request");
    let sent = send("a=1").await.unwrap();
    assert_eq!(sent.status(), 200);
    assert_eq!(sent.headers()["x-keyden-approval-id"], id);
    // The approval is used up, so this asks for a new one.
    let third: Value = send("a=1").await.unwrap().json().await.unwrap();
    assert_eq!(third["error"]["code"], "APPROVAL_REQUIRED");
    assert_ne!(third["error"]["details"]["approval_id"], id);
}
