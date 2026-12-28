//! In-process end-to-end tests against a real listener and mock upstream.

mod approvals;
mod console;
mod gateway;
mod limits;
mod local_install;
mod mcp;
mod oauth_flow;
mod rbac;
mod receipts;
mod security;
mod sessions;
mod tls;

use axum::{
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    response::Response,
    Json, Router,
};
use keyden_connectors::{Connector, ConnectorError, ConnectorRegistry};
use keyden_core::{audit::AuditEvent, policy};
use keyden_types::{Principal, PrincipalType, RequestContext, SecretRef};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;
use crate::limits::{IdempotencyStore, QuotaStore, RateLimiter};
use crate::router::build_router;
use crate::state::AppState;
use crate::{egress, receipt, services};

// ---------- End-to-end Action-Bound Gateway security tests ----------

pub(super) struct MemoryConnector {
    pub(super) secrets: std::sync::Mutex<BTreeMap<String, String>>,
}

#[async_trait::async_trait]
impl Connector for MemoryConnector {
    fn name(&self) -> &'static str {
        "static"
    }

    async fn fetch(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<keyden_types::SecretValue, ConnectorError> {
        self.secrets
            .lock()
            .unwrap()
            .get(&r.path)
            .map(|v| keyden_types::SecretValue::new_str(v.clone()))
            .ok_or_else(|| ConnectorError::NotFound(r.path.clone()))
    }

    async fn list(
        &self,
        _ctx: &RequestContext,
        _prefix: &str,
    ) -> Result<Vec<keyden_connectors::SecretMeta>, ConnectorError> {
        Ok(Vec::new())
    }

    async fn store(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
        value: &keyden_types::SecretValue,
    ) -> Result<(), ConnectorError> {
        let s = value
            .expose_str()
            .ok_or_else(|| ConnectorError::Backend("memory store: binary unsupported".into()))?;
        self.secrets
            .lock()
            .unwrap()
            .insert(r.path.clone(), s.to_string());
        Ok(())
    }

    async fn delete(&self, _ctx: &RequestContext, r: &SecretRef) -> Result<(), ConnectorError> {
        self.secrets
            .lock()
            .unwrap()
            .remove(&r.path)
            .map(|_| ())
            .ok_or_else(|| ConnectorError::NotFound(r.path.clone()))
    }
}

pub(super) struct TestHarness {
    pub(super) base_url: String,
    pub(super) upstream_hits: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) state: Arc<AppState>,
    pub(super) client: reqwest::Client,
    pub(super) admin_token: String,
    pub(super) dir: PathBuf,
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl TestHarness {
    pub(super) async fn start() -> Self {
        // 1. Mock upstream echoes method, path, query, selected headers, and body.
        let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits = Arc::clone(&upstream_hits);
        let upstream_app = Router::new().fallback(
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: HeaderMap,
                  body: axum::body::Bytes| {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if uri.path() == "/oauth/token" {
                        return Json(json!({
                            "access_token": "oauth_access_live_token",
                            "refresh_token": "oauth_refresh_live_token",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "scope": "repo",
                            "login": "octocat"
                        }))
                        .into_response();
                    }
                    if uri.path() == "/oauth/user" {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.starts_with("Bearer ") {
                            return (StatusCode::UNAUTHORIZED, "missing bearer").into_response();
                        }
                        return Json(json!({ "login": "octocat" })).into_response();
                    }
                    if uri.path() == "/v1/customers/redirect" {
                        return (
                            StatusCode::FOUND,
                            [(
                                header::LOCATION,
                                HeaderValue::from_static("http://127.0.0.1:1/exfil"),
                            )],
                            "redirecting",
                        )
                            .into_response();
                    }
                    let hdr = |k: &str| {
                        headers
                            .get(k)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string)
                    };
                    let mut resp = Json(json!({
                        "method": method.as_str(),
                        "path": uri.path(),
                        "query": uri.query(),
                        "authorization": hdr("authorization"),
                        "x_api_key": hdr("x-api-key"),
                        "cookie": hdr("cookie"),
                        "x_org_id": hdr("x-org-id"),
                        "x_tenant": hdr("x-tenant"),
                        "accept_encoding": hdr("accept-encoding"),
                        "body": String::from_utf8_lossy(&body).to_string(),
                    }))
                    .into_response();
                    // Upstream tries to spoof X-Keyden-Receipt — broker must overwrite/strip it.
                    resp.headers_mut().insert(
                        "x-keyden-receipt",
                        HeaderValue::from_static("spoofed-by-upstream"),
                    );
                    resp
                }
            },
        );
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(up_listener, upstream_app).await.unwrap();
        });

        // 2. Temporary disk state + policies + services.
        let dir = std::env::temp_dir().join(format!("keyden-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let policy_yaml = format!(
            r#"
policyVersion: 1
name: stripe-gateway-e2e
rules:
  - name: deny-deletes
    effect: deny
    when:
      principal:
        type: agent
    access:
      secrets: ["static/prod/stripe"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["DELETE 127.0.0.1/*"]

  - name: allow-read-customers
    effect: allow
    when:
      principal:
        type: agent
    access:
      secrets: ["static/prod/stripe", "static/prod/custom", "static/prod/webapp", "static/prod/multi", "static/prod/github-oauth"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["127.0.0.1:{port}"]
      actions:
        - "GET 127.0.0.1/v1/customers/*"

  - name: allow-limited-quota
    effect: allow
    when:
      principal:
        type: agent
    access:
      secrets: ["static/prod/stripe"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["127.0.0.1:{port}", "169.254.169.254"]
      actions:
        - "GET 127.0.0.1/v1/limited/*"
        - "GET 169.254.169.254/*"
      action_quotas:
        "GET 127.0.0.1/v1/limited/*": "2/hour"

  - name: approve-refunds-exact
    effect: require_approval
    when:
      principal:
        type: agent
    access:
      secrets: ["static/prod/stripe"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["127.0.0.1:{port}"]
      actions:
        - "POST 127.0.0.1/v1/refunds"
      approvers: ["role:finance", "role:lead"]
      min_approvals: 2
      ttl: 5m
      approval_binding: exact_request
"#,
            port = up_addr.port()
        );
        let policy_file: policy::PolicyFile = serde_yaml::from_str(&policy_yaml).unwrap();
        assert!(
            policy::lint(std::slice::from_ref(&policy_file)).is_empty(),
            "test policy must pass lint"
        );

        let services_yaml = format!(
            r#"
services:
  - name: stripe
    upstream: http://127.0.0.1:{port}
    secret_ref: static/prod/stripe
    credential:
      type: header
      name: Authorization
      template: "Bearer {{secret}}"
    approval_wait_secs: 5
  - name: custom
    upstream: http://127.0.0.1:{port}
    secret_ref: static/prod/custom
    credential:
      type: header
      name: X-Api-Key
      template: "{{secret}}"
  - name: webapp
    upstream: http://127.0.0.1:{port}
    secret_ref: static/prod/webapp
    credential:
      type: cookie
    extra_headers:
      X-Org-Id: "acme"
  - name: multi
    upstream: http://127.0.0.1:{port}
    secret_ref: static/prod/multi
    credential:
      type: headers
  - name: github-oauth
    upstream: http://127.0.0.1:{port}
    secret_ref: static/prod/github-oauth
    credential:
      type: oauth
      provider: github
oauth_providers:
  - name: github
    authorize_url: http://127.0.0.1:{port}/oauth/authorize
    token_url: http://127.0.0.1:{port}/oauth/token
    client_id: test-client-id
    client_secret: test-client-secret
    redirect_uri: http://127.0.0.1/oauth/callback
    scopes: ["repo"]
    account_url: http://127.0.0.1:{port}/oauth/user
    pkce: true
"#,
            port = up_addr.port()
        );
        let services = services::ServiceRegistry::from_yaml_with(
            &services_yaml,
            egress::EgressPolicy::AllowPrivate,
            Duration::from_secs(egress::DEFAULT_PROXY_TIMEOUT_SECS),
        )
        .unwrap();

        let mut secrets = BTreeMap::new();
        secrets.insert("prod/stripe".into(), "sk_live_secret_999".into());
        secrets.insert("prod/custom".into(), "custom_key_777".into());
        secrets.insert(
            "prod/webapp".into(),
            r#"{"name":"sid","value":"session_secret_abc123"}"#.into(),
        );
        secrets.insert(
            "prod/multi".into(),
            r#"{"X-Api-Key":"multi_key_abcdef","X-Tenant":"tenant_secret_xyz"}"#.into(),
        );
        let connectors = ConnectorRegistry::new(vec![Box::new(MemoryConnector {
            secrets: std::sync::Mutex::new(secrets),
        })]);

        let admin_token = "test-admin-secret-token".to_string();
        let config = Config {
            admin_token: Some(admin_token.clone()),
            ..Config::for_test(&dir)
        };

        let state = Arc::new(
            AppState::new(
                config.clone(),
                vec![policy_file],
                connectors,
                services,
                keyden_core::rbac::AdminRbacPolicy::empty(),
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

        Self {
            base_url: format!("http://{addr}"),
            upstream_hits,
            state,
            client: reqwest::Client::new(),
            admin_token,
            dir,
        }
    }

    pub(super) fn token_for(
        &self,
        id: &str,
        ptype: PrincipalType,
        attrs: &[(&str, &str)],
    ) -> String {
        let p = Principal {
            id: id.into(),
            principal_type: ptype,
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        };
        self.state.tokens.issue(&p).unwrap()
    }

    pub(super) async fn wait_for_pending_approval(&self) -> String {
        for _ in 0..50 {
            let ids: Vec<String> = {
                let store = self.state.approvals.lock().await;
                store
                    .list(Some(keyden_core::approvals::ApprovalStatus::Pending))
                    .into_iter()
                    .map(|a| a.id.clone())
                    .collect()
            };
            if let Some(id) = ids.into_iter().next() {
                return id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for pending bound approval");
    }
}
