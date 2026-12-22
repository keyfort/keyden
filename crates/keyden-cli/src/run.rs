//! Secretless `keyden run` (RFC-0003).
//!
//! Starts a broker session, holds the session token in a localhost
//! reverse proxy, and gives the child only placeholder credentials plus
//! `/p/{service}` base URLs. The starter token never enters the child.

use crate::{require_url, BrokerClient};
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use keyden_types::SecretValue;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

struct ProxyState {
    broker: String,
    session_token: SecretValue,
    nonce: String,
    http: reqwest::Client,
}

/// True when an inherited env var is a credential the child must not see.
fn is_credential_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("KEYDEN_") {
        return true;
    }
    const EXACT: &[&str] = &[
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "AZURE_CLIENT_SECRET",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NPM_TOKEN",
        "STRIPE_API_KEY",
        "STRIPE_SECRET_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ];
    if EXACT.iter().any(|k| *k == upper) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_API_KEY",
        "_SECRET_KEY",
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_PRIVATE_KEY",
        "_ACCESS_KEY",
        "_AUTH_TOKEN",
    ];
    SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
}

/// Build the child environment for a secretless run.
///
/// Inherited vendor keys are stripped even when that service is outside
/// the session. Placeholders from the run plan are written afterwards.
pub(crate) fn child_env(
    current: impl IntoIterator<Item = (String, String)>,
    local_base: &str,
    run_plan: &[serde_json::Value],
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = current.into_iter().collect();
    env.retain(|name, _| !is_credential_env(name));
    for svc in run_plan {
        if let Some(map) = svc.get("placeholders").and_then(|v| v.as_object()) {
            for (name, value) in map {
                if let Some(v) = value.as_str() {
                    env.insert(name.clone(), v.to_string());
                }
            }
        }
        let base_path = svc
            .get("base_path")
            .and_then(|v| v.as_str())
            .unwrap_or("/p");
        let url = format!("{local_base}{base_path}");
        if let Some(vars) = svc.get("base_url_env").and_then(|v| v.as_array()) {
            for var in vars {
                if let Some(name) = var.as_str() {
                    env.insert(name.to_string(), url.clone());
                }
            }
        }
    }
    env
}

fn random_nonce() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

async fn proxy_handler(
    State(state): State<Arc<ProxyState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let prefix = format!("/r/{}/", state.nonce);
    let Some(rest) = uri.path().strip_prefix(&prefix) else {
        return (StatusCode::NOT_FOUND, "unknown run proxy path").into_response();
    };
    if !rest.starts_with("p/") && !rest.starts_with("r/") {
        return (StatusCode::FORBIDDEN, "run proxy forwards /p and /r only").into_response();
    }
    let mut url = format!("{}/{}", state.broker.trim_end_matches('/'), rest);
    if let Some(q) = uri.query() {
        url.push('?');
        url.push_str(q);
    }

    let Ok(forward_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return (StatusCode::METHOD_NOT_ALLOWED, "unsupported method").into_response();
    };
    let mut req = state.http.request(forward_method, url);
    for (k, v) in &headers {
        let name = k.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str()) || name == "x-keyden-token" {
            continue;
        }
        req = req.header(k, v);
    }
    let Some(token) = state.session_token.expose_str() else {
        return (
            StatusCode::BAD_GATEWAY,
            "run proxy session token is unreadable",
        )
            .into_response();
    };
    req = req.header("X-Keyden-Token", token);
    req = req.body(body.to_vec());

    match req.send().await {
        Ok(up) => {
            let status =
                StatusCode::from_u16(up.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut out = Response::builder().status(status);
            for (k, v) in up.headers() {
                let name = k.as_str().to_ascii_lowercase();
                if HOP_BY_HOP.contains(&name.as_str()) {
                    continue;
                }
                out = out.header(k, v);
            }
            out.body(Body::from_stream(up.bytes_stream()))
                .unwrap_or_else(|_| {
                    (StatusCode::BAD_GATEWAY, "run proxy response failed").into_response()
                })
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "run proxy could not reach broker").into_response(),
    }
}

async fn start_proxy(
    broker: String,
    session_token: SecretValue,
    nonce: String,
) -> anyhow::Result<(SocketAddr, oneshot::Sender<()>)> {
    let state = Arc::new(ProxyState {
        broker,
        session_token,
        nonce,
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
    });
    let app = Router::new().fallback(proxy_handler).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    Ok((addr, tx))
}

pub(crate) async fn cmd_run_secretless(
    url: Option<&str>,
    services: Vec<String>,
    ttl: Option<String>,
    label: Option<String>,
    workdir: Option<PathBuf>,
    command: Vec<String>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    let mut body = serde_json::json!({ "services": services });
    if let Some(ttl) = ttl {
        body["ttl"] = serde_json::Value::String(ttl);
    }
    if let Some(label) = label {
        body["label"] = serde_json::Value::String(label);
    }
    let created = client.post("/v1/sessions", body).await?;
    let session_id = created
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("session response missing id"))?
        .to_string();
    let session_token = SecretValue::new_str(
        created
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("session response missing token"))?,
    );
    let run_plan = created
        .get("run_plan")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let nonce = random_nonce();
    let (addr, shutdown) = start_proxy(base.to_string(), session_token, nonce.clone()).await?;
    let local_base = format!("http://{addr}/r/{nonce}");
    eprintln!("keyden: session {session_id} via {local_base}/p/… (ends when the command exits)");

    let env = child_env(std::env::vars(), &local_base, &run_plan);
    let mut proc = tokio::process::Command::new(&command[0]);
    proc.args(&command[1..]);
    proc.env_clear();
    proc.envs(&env);
    if let Some(wd) = workdir {
        proc.current_dir(wd);
    }
    let status = proc.status().await;
    let _ = shutdown.send(());
    if let Err(e) = client.delete(&format!("/v1/sessions/{session_id}")).await {
        eprintln!("keyden: warning: could not end session {session_id}: {e}");
    }
    let status = status?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_env_sets_placeholders_and_strips_starter_tokens() {
        let current = vec![
            ("PATH".into(), "/bin".into()),
            ("KEYDEN_TOKEN".into(), "starter-jwt".into()),
            ("KEYDEN_ADMIN_TOKEN".into(), "admin".into()),
            ("STRIPE_SECRET_KEY".into(), "sk_live_real".into()),
            ("OPENAI_API_KEY".into(), "sk-real".into()),
            ("GITHUB_TOKEN".into(), "ghp_inherited".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "aws-secret".into()),
        ];
        let plan = vec![
            serde_json::json!({
                "name": "stripe",
                "base_path": "/p/stripe",
                "base_url_env": ["STRIPE_API_BASE"],
                "placeholders": {
                    "STRIPE_API_KEY": "keyden-managed",
                    "STRIPE_SECRET_KEY": "keyden-managed"
                }
            }),
            serde_json::json!({
                "name": "openai",
                "base_path": "/p/openai/v1",
                "base_url_env": ["OPENAI_BASE_URL"],
                "placeholders": { "OPENAI_API_KEY": "keyden-managed" }
            }),
        ];
        let env = child_env(current, "http://127.0.0.1:9/r/nonce", &plan);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/bin"));
        assert!(!env.contains_key("KEYDEN_TOKEN"));
        assert!(!env.contains_key("KEYDEN_ADMIN_TOKEN"));
        assert_eq!(
            env.get("STRIPE_SECRET_KEY").map(String::as_str),
            Some("keyden-managed")
        );
        assert_eq!(
            env.get("STRIPE_API_BASE").map(String::as_str),
            Some("http://127.0.0.1:9/r/nonce/p/stripe")
        );
        assert_eq!(
            env.get("OPENAI_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:9/r/nonce/p/openai/v1")
        );
        assert_eq!(
            env.get("OPENAI_API_KEY").map(String::as_str),
            Some("keyden-managed")
        );
        assert!(!env.contains_key("GITHUB_TOKEN"));
        assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!env.values().any(|v| {
            v.contains("sk_live_real")
                || v.contains("sk-real")
                || v.contains("ghp_inherited")
                || v.contains("aws-secret")
        }));
    }

    #[tokio::test]
    async fn run_proxy_forwards_p_with_session_token_and_rejects_other_paths() {
        let broker = Router::new().fallback(|uri: Uri, headers: HeaderMap| async move {
            let token = headers
                .get("x-keyden-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            axum::Json(serde_json::json!({
                "path": uri.path(),
                "token": token,
            }))
        });
        let broker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = broker_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(broker_listener, broker).await.unwrap();
        });

        let (addr, shutdown) = start_proxy(
            format!("http://{broker_addr}"),
            SecretValue::new_str("kd_sess_testtoken"),
            "noncevalue".into(),
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();

        let ok = client
            .get(format!(
                "http://{addr}/r/noncevalue/p/stripe/v1/customers/cus_1"
            ))
            .header("Authorization", "Bearer keyden-managed")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let body: serde_json::Value = ok.json().await.unwrap();
        assert_eq!(body["path"], "/p/stripe/v1/customers/cus_1");
        assert_eq!(body["token"], "kd_sess_testtoken");

        let missing = client
            .get(format!("http://{addr}/p/stripe/v1/customers/cus_1"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), 404);

        let inject = client
            .post(format!("http://{addr}/r/noncevalue/v1/inject"))
            .send()
            .await
            .unwrap();
        assert_eq!(inject.status(), 403);

        let _ = shutdown.send(());
    }
}
