//! HTTP client for the broker.

use crate::output::{error, exit};
use keyden_core::home::{KeydenHome, LocalCredentials};
use keyden_types::SecretValue;
use serde_json::Value;
use std::time::Duration;

pub(crate) const DEFAULT_URL: &str = "http://127.0.0.1:8400";
/// Set by `keyden run` for the agent. Its presence means this process is
/// inside an agent session.
pub(crate) const PROXY_ENV: &str = "KEYDEN_PROXY_URL";

/// The session proxy address when running inside `keyden run`.
pub(crate) fn session_proxy() -> Option<String> {
    std::env::var(PROXY_ENV).ok().filter(|v| !v.is_empty())
}

/// `--url`, else the broker `keyden start` launched, else the default.
pub(crate) fn resolve_url(url: Option<&str>) -> String {
    url.map(str::to_string)
        .or_else(crate::commands::server::running_url)
        .unwrap_or_else(|| DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// Local credentials are only ever sent to this machine.
fn is_loopback(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| match u.host() {
        Some(url_host) => {
            let host = url_host.to_string();
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        None => false,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Operator,
    Agent,
}

/// Client over the broker REST API.
///
/// Credentials, in order: `KEYDEN_TOKEN`, `KEYDEN_ADMIN_TOKEN` and mTLS
/// certificates from the environment, then the local home directory.
pub(crate) struct BrokerClient {
    http: reqwest::Client,
    base: String,
    token: Option<SecretValue>,
    admin_token: Option<SecretValue>,
    /// The credential came from the local home, so this caller is the
    /// local operator rather than a remote principal.
    local: bool,
    role: Role,
    /// The broker proved it knows the local credential.
    proven: tokio::sync::OnceCell<()>,
}

impl BrokerClient {
    /// For managing the broker. Refused inside an agent session: an
    /// agent asks, and the operator decides from their own terminal.
    pub(crate) fn operator(url: Option<&str>) -> anyhow::Result<Self> {
        if session_proxy().is_some() {
            return Err(error(
                exit::AUTH,
                "this command is for the operator and does not run inside an agent session",
                "run it from a terminal that was not started by `keyden run`",
            ));
        }
        Self::build(url, Role::Operator)
    }

    /// For starting agent sessions and other data-plane calls.
    pub(crate) fn caller(url: Option<&str>) -> anyhow::Result<Self> {
        Self::build(url, Role::Agent)
    }

    fn build(url: Option<&str>, role: Role) -> anyhow::Result<Self> {
        let base = resolve_url(url);
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        let has_mtls = match (env("KEYDEN_TLS_CERT"), env("KEYDEN_TLS_KEY")) {
            (Some(cert), Some(key)) => {
                let read =
                    |p: &str| std::fs::read(p).map_err(|e| anyhow::anyhow!("cannot read {p}: {e}"));
                let mut pem = read(&cert)?;
                pem.extend_from_slice(&read(&key)?);
                builder = builder.identity(
                    reqwest::Identity::from_pem(&pem)
                        .map_err(|e| anyhow::anyhow!("invalid client certificate or key: {e}"))?,
                );
                true
            }
            (None, None) => false,
            _ => anyhow::bail!("KEYDEN_TLS_CERT and KEYDEN_TLS_KEY must be set together"),
        };
        if let Some(ca) = env("KEYDEN_TLS_CA") {
            let pem = std::fs::read(&ca).map_err(|e| anyhow::anyhow!("cannot read {ca}: {e}"))?;
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(&pem)
                    .map_err(|e| anyhow::anyhow!("invalid CA certificate: {e}"))?,
            );
        }

        let mut token = env("KEYDEN_TOKEN").map(SecretValue::new_str);
        let admin_token = env("KEYDEN_ADMIN_TOKEN").map(SecretValue::new_str);
        let mut local = false;
        let has_env_credential =
            token.is_some() || has_mtls || (role == Role::Operator && admin_token.is_some());
        if !has_env_credential && is_loopback(&base) {
            if let Some(home) = KeydenHome::from_env().filter(KeydenHome::is_initialized) {
                let path = home.credentials();
                let creds = LocalCredentials::load(&path)
                    .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
                token = Some(match role {
                    Role::Operator => creds.operator,
                    Role::Agent => creds.agent,
                });
                local = true;
            }
        }
        Ok(Self {
            http: builder.build()?,
            base,
            token,
            admin_token: admin_token.filter(|_| role == Role::Operator || !local),
            local,
            role,
            proven: tokio::sync::OnceCell::new(),
        })
    }

    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    pub(crate) fn is_local(&self) -> bool {
        self.local
    }

    /// Whether the admin token is what authenticates this client.
    pub(crate) fn has_admin_token(&self) -> bool {
        self.admin_token.is_some()
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<Value> {
        if self.local {
            self.proven.get_or_try_init(|| self.check_broker()).await?;
        }
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string());
        if let Some(t) = self.token.as_ref().and_then(SecretValue::expose_str) {
            req = req.bearer_auth(t);
        }
        if let Some(t) = self.admin_token.as_ref().and_then(SecretValue::expose_str) {
            req = req.header("X-Admin-Token", t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.map_err(|e| unreachable(&self.base, &e))?;
        parse(resp).await
    }

    /// Make sure the program on this port is our broker, and not another
    /// one waiting to be handed the credential.
    async fn check_broker(&self) -> anyhow::Result<()> {
        use sha2::Digest as _;
        let token = self.token.as_ref().and_then(SecretValue::expose_str);
        let port = reqwest::Url::parse(&self.base)
            .ok()
            .and_then(|u| u.port_or_known_default());
        let (Some(token), Some(port)) = (token, port) else {
            anyhow::bail!("cannot check the broker at {}", self.base);
        };
        let nonce = keyden_core::home::random_token("");
        let resp = self
            .http
            .post(format!("{}/v1/broker/proof", self.base))
            .json(&serde_json::json!({
                "role": match self.role {
                    Role::Operator => "operator",
                    Role::Agent => "agent",
                },
                "nonce": nonce,
            }))
            .send()
            .await
            .map_err(|e| unreachable(&self.base, &e))?;
        let answer: Value = resp.json().await.unwrap_or(Value::Null);
        let digest: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
        let expected = keyden_core::home::broker_proof(&digest, port, &nonce);
        if answer["proof"].as_str() == Some(expected.as_str()) {
            return Ok(());
        }
        Err(error(
            exit::AUTH,
            format!(
                "the program at {} did not prove that it is your broker, so nothing was sent to it",
                self.base
            ),
            "restart yours with `keyden stop` and `keyden start`. For a broker with other \
             credentials, set KEYDEN_TOKEN",
        ))
    }

    pub(crate) async fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.send(reqwest::Method::GET, path, None).await
    }
    pub(crate) async fn delete(&self, path: &str) -> anyhow::Result<Value> {
        self.send(reqwest::Method::DELETE, path, None).await
    }
    pub(crate) async fn post(&self, path: &str, body: Value) -> anyhow::Result<Value> {
        self.send(reqwest::Method::POST, path, Some(body)).await
    }
    pub(crate) async fn put(&self, path: &str, body: Value) -> anyhow::Result<Value> {
        self.send(reqwest::Method::PUT, path, Some(body)).await
    }
    pub(crate) async fn patch(&self, path: &str, body: Value) -> anyhow::Result<Value> {
        self.send(reqwest::Method::PATCH, path, Some(body)).await
    }
}

fn unreachable(base: &str, e: &reqwest::Error) -> anyhow::Error {
    if e.is_connect() || e.is_timeout() {
        error(
            exit::UNREACHABLE,
            format!("no Keyden broker is answering at {base}"),
            "start one with `keyden start`, or point at another with --url",
        )
    } else {
        anyhow::anyhow!("request to {base} failed: {e}")
    }
}

/// Read a JSON response, turning the broker's error envelope into an
/// error with the right exit code.
pub(crate) async fn parse(resp: reqwest::Response) -> anyhow::Result<Value> {
    let status = resp.status();
    let json: Value = resp.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        return Ok(json);
    }
    let field = |p: &str| json.pointer(p).and_then(Value::as_str);
    let message = field("/error/message").map_or_else(
        || format!("the broker answered HTTP {}", status.as_u16()),
        crate::output::clean,
    );
    Err(match status.as_u16() {
        401 => error(
            exit::AUTH,
            message,
            "on this machine run `keyden init`; for a remote broker set KEYDEN_TOKEN",
        ),
        403 => error(exit::AUTH, message, None),
        _ => error(exit::ERROR, message, None),
    })
}

/// Minimal percent-encoding for one path segment or query value.
pub(crate) fn urlencode(s: &str) -> String {
    s.bytes()
        .fold(String::with_capacity(s.len()), |mut out, b| {
            match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_credentials_only_go_to_this_machine() {
        for local in [
            "http://127.0.0.1:8400",
            "http://localhost:9000",
            "http://[::1]:8400",
        ] {
            assert!(is_loopback(local), "{local}");
        }
        for remote in [
            "https://keyden.example.com",
            "http://127.0.0.1.evil.example",
            "http://10.0.0.4:8400",
            "http://localhost@evil.example",
        ] {
            assert!(!is_loopback(remote), "{remote}");
        }
    }

    #[test]
    fn path_segments_are_encoded() {
        assert_eq!(urlencode("a/b ü"), "a%2Fb%20%C3%BC");
    }

    #[tokio::test]
    async fn an_impostor_on_the_port_gets_no_credential() {
        use std::sync::{Arc, Mutex};
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let log = Arc::clone(&log);
            async move {
                log.lock().unwrap().push(format!("{req:?}"));
                axum::Json(serde_json::json!({ "proof": "00" }))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = BrokerClient {
            http: reqwest::Client::new(),
            base,
            token: Some(SecretValue::new_str("kd_op_test")),
            admin_token: None,
            local: true,
            role: Role::Operator,
            proven: tokio::sync::OnceCell::new(),
        };
        assert!(client.get("/admin/v1/stats").await.is_err());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].contains("kd_op_test"), "{}", seen[0]);
    }
}
