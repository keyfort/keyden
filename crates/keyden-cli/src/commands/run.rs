//! Secretless `keyden run` (RFC-0003).
//!
//! Starts a broker session, holds the session token in a localhost
//! reverse proxy, and gives the child only placeholder credentials plus
//! `/p/{service}` base URLs. The starter token never enters the child.
//!
//! This keeps keys away from the command. It is not a full sandbox. See
//! `isolate` for what the command is stopped from reading.

mod tools;

use crate::client::{BrokerClient, PROXY_ENV};
use crate::output::{error, exit, note};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use keyden_core::session::AgentName;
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
pub(crate) fn is_credential_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("KEYDEN_") {
        return true;
    }
    const EXACT: &[&str] = &[
        "DATABASE_URL",
        "REDIS_URL",
        "MONGODB_URI",
        "MYSQL_PWD",
        "PGPASSWORD",
        "API_KEY",
        "PASSWORD",
        "SECRET",
        "TOKEN",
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
        // Not a key, but whoever can reach it can sign in with every key
        // that it holds.
        "SSH_AUTH_SOCK",
    ];
    if EXACT.iter().any(|k| *k == upper) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_KEY",
        "_SECRET",
        "_SECRETS",
        "_TOKEN",
        "_PAT",
        "_PASSWORD",
        "_PASSWD",
        "_PASSPHRASE",
        "_PASS",
        "_CREDENTIAL",
        "_CREDENTIALS",
        "_DSN",
        "_CONNECTION_STRING",
    ];
    SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
}

/// True for the key of an API, which could be a service. Other credentials
/// belong to the shell or to tools in it.
pub(crate) fn is_api_key_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.ends_with("API_KEY")
        || upper.ends_with("_SECRET_KEY")
        || matches!(upper.as_str(), "GITHUB_TOKEN" | "GH_TOKEN")
}

/// True when a value is plainly a credential, whatever it is called.
fn is_credential_value(value: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "sk-",
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "-----BEGIN",
    ];
    if PREFIXES.iter().any(|p| value.starts_with(p)) {
        return true;
    }
    // A URL with a password in it: scheme://user:password@host
    value
        .split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .and_then(|authority| authority.rsplit_once('@'))
        .is_some_and(|(user, _)| user.split_once(':').is_some_and(|(_, p)| !p.is_empty()))
}

/// Which of the caller's variables the command does not get, for a note.
/// Placeholders and Keyden's own variables are no surprise.
fn hidden_names(current: &[(String, String)], child: &BTreeMap<String, String>) -> Vec<String> {
    let mut names: Vec<String> = current
        .iter()
        .map(|(name, _)| name)
        .filter(|name| !name.starts_with("KEYDEN_") && !child.contains_key(*name))
        .cloned()
        .collect();
    // API keys first: those are the ones a command misses.
    names.sort_by_key(|n| (!is_api_key_env(n), n.clone()));
    names
}

fn hidden_note(names: &[String]) -> Option<String> {
    let shown = match names {
        [] => return None,
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, rest @ ..] => format!("{a}, {b}, and {} more", rest.len()),
    };
    Some(crate::output::clean(&format!(
        "hid {shown} from the command; if it needs one itself, pass --keep-env NAME"
    )))
}

/// Build the child environment for a secretless run.
///
/// Inherited vendor keys are stripped even when that service is outside
/// the session, except for names in `keep`. Placeholders from the run plan
/// are written afterwards.
fn child_env(
    current: impl IntoIterator<Item = (String, String)>,
    keep: &[String],
    local_base: &str,
    run_plan: &[serde_json::Value],
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = current.into_iter().collect();
    env.retain(|name, value| {
        let kept = keep.contains(name) && !name.starts_with("KEYDEN_");
        kept || !(is_credential_env(name) || is_credential_value(value))
    });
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
    // For agents: one address for every service, and their names. Only
    // set here, so its presence marks an agent session.
    env.insert(PROXY_ENV.to_string(), local_base.to_string());
    let names: Vec<&str> = run_plan.iter().filter_map(|s| s["name"].as_str()).collect();
    env.insert("KEYDEN_SERVICES".to_string(), names.join(","));
    env
}

/// Paths the session token may use, besides service calls: describe the
/// session and dry-run a call. Ending the session stays with `run`.
fn is_forwarded(method: &Method, path: &str) -> bool {
    path.starts_with("p/")
        || path.starts_with("r/")
        || (method == Method::GET && matches!(path, "v1/sessions/me" | "v1/sessions/me/services"))
        || (method == Method::POST && path == "v1/check")
}

fn random_nonce() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

async fn proxy_handler(State(state): State<Arc<ProxyState>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let (method, uri, headers) = (parts.method, parts.uri, parts.headers);
    let prefix = format!("/r/{}/", state.nonce);
    let Some(rest) = uri.path().strip_prefix(&prefix) else {
        return (StatusCode::NOT_FOUND, "unknown run proxy path").into_response();
    };
    if !is_forwarded(&method, rest) {
        return (
            StatusCode::FORBIDDEN,
            "an agent session can only call its services",
        )
            .into_response();
    }
    let target = match uri.query() {
        Some(query) => format!("{rest}?{query}"),
        None => rest.to_string(),
    };
    forward(&state, &method, &target, &headers, body).await
}

/// Send a request to the broker as this session.
async fn forward(
    state: &ProxyState,
    method: &Method,
    target: &str,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    // The broker has the last word on size. This only bounds what is held.
    let Ok(body) = axum::body::to_bytes(body, keyden_core::git::MAX_REQUEST_BYTES).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "the request is too large").into_response();
    };
    let Some(token) = state.session_token.expose_str() else {
        return (
            StatusCode::BAD_GATEWAY,
            "run proxy session token is unreadable",
        )
            .into_response();
    };
    let url = format!("{}/{target}", state.broker.trim_end_matches('/'));
    let mut request = state.http.request(method.clone(), url);
    for (name, value) in headers {
        let skip = HOP_BY_HOP.contains(&name.as_str())
            || matches!(name.as_str(), "x-keyden-token" | "x-admin-token");
        if !skip {
            request = request.header(name, value);
        }
    }
    relay(
        request
            .header("X-Keyden-Token", token)
            .body(body)
            .send()
            .await,
    )
}

/// Pass a reply on while it arrives.
fn relay(reply: reqwest::Result<reqwest::Response>) -> Response {
    let Ok(reply) = reply else {
        return (StatusCode::BAD_GATEWAY, "run proxy got no answer").into_response();
    };
    let mut response = Response::new(Body::empty());
    *response.status_mut() = reply.status();
    for (name, value) in reply.headers() {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            response.headers_mut().append(name.clone(), value.clone());
        }
    }
    *response.body_mut() = Body::from_stream(reply.bytes_stream());
    response
}

async fn start_proxy(
    broker: String,
    session_token: SecretValue,
    nonce: String,
) -> anyhow::Result<(SocketAddr, oneshot::Sender<()>, Arc<ProxyState>)> {
    let state = Arc::new(ProxyState {
        broker,
        session_token,
        nonce,
        http: reqwest::Client::builder()
            // The broker holds a call for up to two minutes while someone
            // decides, and a model may stream for much longer, so only
            // silence counts as a timeout.
            .read_timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
    });
    let app = Router::new()
        .fallback(proxy_handler)
        .with_state(Arc::clone(&state));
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
    Ok((addr, tx, state))
}

pub(crate) struct Options {
    pub(crate) services: Vec<String>,
    pub(crate) ttl: Option<String>,
    pub(crate) label: Option<String>,
    pub(crate) agent: Option<AgentName>,
    pub(crate) workdir: Option<PathBuf>,
    /// Credential variables the command may see after all.
    pub(crate) keep_env: Vec<String>,
    pub(crate) isolate: bool,
}

pub(crate) async fn run(
    url: Option<&str>,
    options: Options,
    command: Vec<String>,
) -> anyhow::Result<i32> {
    let Options {
        services,
        ttl,
        label,
        agent,
        workdir,
        keep_env,
        isolate,
    } = options;
    // Before a session exists, so a mistake here leaves nothing behind.
    let program = super::isolate::Program::new(&command, isolate)?;
    let client = BrokerClient::caller(url)?;
    let program_name = program_name(&command[0]);
    // On a shared broker the caller has an identity of its own.
    let agent = agent
        .or_else(|| AgentName::for_program(program_name.as_deref()?).filter(|_| client.is_local()));
    let label = label.or(program_name);
    let mut body = serde_json::json!({ "services": services, "label": label, "agent": agent });
    if let Some(ttl) = ttl {
        body["ttl"] = serde_json::Value::String(ttl);
    }
    let created = client.post("/v1/sessions", body).await.map_err(|e| {
        if e.to_string().contains("no /p services") {
            error(
                exit::ERROR,
                "there are no services for this command to use yet",
                "add one with `keyden service add stripe`",
            )
        } else {
            e
        }
    })?;
    let field = |k: &str| {
        created[k]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("session response is missing {k}"))
    };
    let session_id = field("id")?.to_string();
    let session_token = SecretValue::new_str(field("token")?);
    let run_plan = created["run_plan"].as_array().cloned().unwrap_or_default();

    let result = supervise(
        &client,
        session_token,
        &run_plan,
        workdir,
        &keep_env,
        &program,
    )
    .await;
    // Whatever happened above, the session must not outlive the command.
    if let Err(e) = client.delete(&format!("/v1/sessions/{session_id}")).await {
        note(format!(
            "could not end session {session_id}: {e}. It expires on its own"
        ));
    }
    result
}

fn program_name(command: &str) -> Option<String> {
    let name = std::path::Path::new(command).file_name()?;
    Some(name.to_string_lossy().into_owned())
}

/// Run the command behind the session proxy and return its exit status.
async fn supervise(
    client: &BrokerClient,
    session_token: SecretValue,
    run_plan: &[serde_json::Value],
    workdir: Option<PathBuf>,
    keep_env: &[String],
    program: &super::isolate::Program,
) -> anyhow::Result<i32> {
    // Before the child exists, so no signal can arrive unhandled.
    let mut signals = Signals::new()?;
    let nonce = random_nonce();
    let (addr, shutdown, proxy) =
        start_proxy(client.base().to_string(), session_token, nonce.clone()).await?;
    let local_base = format!("http://{addr}/r/{nonce}");
    let names: Vec<&str> = run_plan.iter().filter_map(|s| s["name"].as_str()).collect();
    if !crate::output::json_mode() {
        note(format!(
            "agent session for {}; it ends when the command exits",
            names.join(", ")
        ));
    }

    let mut proc = tokio::process::Command::new(&program.path);
    // Variables that are not UTF-8 cannot be checked, so they are dropped.
    let current: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let mut env = child_env(current.clone(), keep_env, &local_base, run_plan);
    let tools = tools::Tools::start(run_plan, &local_base, &proxy)?;
    env.extend(tools.env().iter().cloned());
    if let Some(text) = hidden_note(&hidden_names(&current, &env)) {
        if !crate::output::json_mode() {
            note(text);
        }
    }
    proc.args(&program.args).env_clear().envs(env);
    if let Some(wd) = workdir {
        proc.current_dir(wd);
    }
    let mut child = proc
        .spawn()
        .map_err(|e| anyhow::anyhow!("cannot run {}: {e}", program.path.display()))?;
    let status = loop {
        tokio::select! {
            status = child.wait() => break status?,
            signal = signals.next() => {
                if let Some(pid) = child.id() {
                    signal.forward(pid);
                }
            }
        }
    };
    let _ = shutdown.send(());
    Ok(exit_code(status))
}

/// A shell reports a command ended by a signal as 128 + the signal.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return 128 + signal;
    }
    status.code().unwrap_or(1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Received {
    /// The terminal already sent Ctrl-C to the child too, so forwarding
    /// it would interrupt the child twice.
    Interrupt,
    #[cfg(unix)]
    Other(nix::sys::signal::Signal),
}

impl Received {
    fn forward(self, pid: u32) {
        match self {
            Self::Interrupt => {}
            #[cfg(unix)]
            Self::Other(signal) => {
                if let Ok(pid) = i32::try_from(pid) {
                    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
                }
            }
        }
        #[cfg(not(unix))]
        let _ = pid;
    }
}

/// Signals that would otherwise end this process before the session.
struct Signals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
}

impl Signals {
    #[cfg(unix)]
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    #[cfg(unix)]
    async fn next(&mut self) -> Received {
        use nix::sys::signal::Signal;
        tokio::select! {
            _ = self.interrupt.recv() => Received::Interrupt,
            _ = self.terminate.recv() => Received::Other(Signal::SIGTERM),
            _ = self.hangup.recv() => Received::Other(Signal::SIGHUP),
        }
    }

    #[cfg(not(unix))]
    fn new() -> std::io::Result<Self> {
        Ok(Self {})
    }

    #[cfg(not(unix))]
    async fn next(&mut self) -> Received {
        let _ = tokio::signal::ctrl_c().await;
        Received::Interrupt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Uri;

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
        let env = child_env(current, &[], "http://127.0.0.1:9/r/nonce", &plan);
        assert_eq!(env.get("PATH").map(String::as_str), Some("/bin"));
        assert!(!env.contains_key("KEYDEN_TOKEN"));
        assert!(!env.contains_key("KEYDEN_ADMIN_TOKEN"));
        assert_eq!(env["KEYDEN_PROXY_URL"], "http://127.0.0.1:9/r/nonce");
        assert_eq!(env["KEYDEN_SERVICES"], "stripe,openai");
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

    #[test]
    fn credentials_are_removed_by_name_and_by_value() {
        let current = [
            ("GITHUB_PAT", "x"),
            ("DATABASE_URL", "postgres://localhost/app"),
            ("SNOWFLAKE_PASS", "x"),
            ("CI_SETTINGS", "ghp_abcdef"),
            ("QUEUE", "amqp://svc:hunter2@mq.internal/x"),
            ("HOMEPAGE", "https://example.com/a:b@c"),
            ("EDITOR", "vim"),
            ("MODEL_API_KEY", "wanted"),
            ("KEYDEN_TOKEN", "never"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let keep = ["MODEL_API_KEY".to_string(), "KEYDEN_TOKEN".to_string()];
        let env = child_env(current, &keep, "http://127.0.0.1:9/r/n", &[]);
        let names: Vec<&str> = env.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "EDITOR",
                "HOMEPAGE",
                "KEYDEN_PROXY_URL",
                "KEYDEN_SERVICES",
                "MODEL_API_KEY"
            ]
        );
    }

    #[test]
    fn a_hidden_credential_is_named_but_never_shown() {
        let current = [
            ("PATH", "/bin"),
            ("A_TOKEN", "t0p"),
            ("B_TOKEN", "t0p"),
            ("ANTHROPIC_API_KEY", "t0p"),
            ("KEYDEN_TOKEN", "t0p"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let env = child_env(current.clone(), &[], "http://127.0.0.1:9/r/n", &[]);
        let names = hidden_names(&current, &env);
        assert_eq!(names, ["ANTHROPIC_API_KEY", "A_TOKEN", "B_TOKEN"]);
        let note = hidden_note(&names).unwrap();
        assert!(note.contains("ANTHROPIC_API_KEY, A_TOKEN, and 1 more"));
        assert!(note.contains("--keep-env"));
        assert!(!note.contains("t0p"));
        assert_eq!(hidden_note(&[]), None);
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

        let (addr, shutdown, _) = start_proxy(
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

    #[test]
    fn sessions_reach_services_and_nothing_else() {
        let ok = |m: Method, p| is_forwarded(&m, p);
        assert!(ok(Method::POST, "p/stripe/v1/refunds"));
        assert!(ok(Method::POST, "v1/check"));
        assert!(ok(Method::GET, "v1/sessions/me/services"));
        assert!(!ok(Method::DELETE, "v1/sessions/me"));
        assert!(!ok(Method::GET, "admin/v1/stats"));
        assert!(!ok(Method::POST, "v1/inject"));
    }

    #[cfg(unix)]
    #[test]
    fn signals_become_shell_style_exit_codes() {
        use std::os::unix::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw;
        assert_eq!(exit_code(status(15)), 143);
        assert_eq!(exit_code(status(7 << 8)), 7);
    }
}
