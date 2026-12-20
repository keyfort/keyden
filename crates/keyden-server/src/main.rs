//! keyden-server — the broker daemon.
//!
//! Phase A + sprint 2: config, mTLS workload identity (ADR-0008),
//! audit log, graceful shutdown, request IDs. Data plane
//! (`/v1/inject`, `/v1/proxy`) lands in sprints 5–8.

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Json, Router,
};
use keyden_core::{audit::AuditEvent, audit_log::AuditLog, identity, policy, token::TokenIssuer};
use keyden_types::Principal;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::rustls::{self, pki_types::PrivateKeyDer, ServerConfig};
use tokio_rustls::TlsAcceptor;

/// Validated server configuration. TLS is required for production;
/// plaintext is allowed only for local dev (logs a loud warning).
#[derive(Debug, Clone)]
struct Config {
    bind: SocketAddr,
    policy_dir: PathBuf,
    audit_log: PathBuf,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
}

impl Config {
    fn from_env() -> anyhow::Result<Self> {
        let port: u16 = std::env::var("KEYDEN_PORT")
            .ok()
            .map(|p| {
                p.parse()
                    .map_err(|_| anyhow::anyhow!("KEYDEN_PORT '{}' is not a valid port", p))
            })
            .transpose()?
            .unwrap_or(8400);
        let host = std::env::var("KEYDEN_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        let bind: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid KEYDEN_BIND/PORT: {e}"))?;
        let path = |k: &str| std::env::var(k).ok().map(PathBuf::from);
        Ok(Self {
            bind,
            policy_dir: path("KEYDEN_POLICY_DIR").unwrap_or_else(|| PathBuf::from("policies")),
            audit_log: path("KEYDEN_AUDIT_LOG").unwrap_or_else(|| PathBuf::from("audit.jsonl")),
            tls_cert: path("KEYDEN_TLS_CERT"),
            tls_key: path("KEYDEN_TLS_KEY"),
            tls_client_ca: path("KEYDEN_TLS_CLIENT_CA"),
        })
    }

    fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() || self.tls_key.is_some() || self.tls_client_ca.is_some()
    }
}

struct AppState {
    config: Config,
    policies: Vec<policy::PolicyFile>,
    audit: Mutex<AuditLog>,
    tokens: TokenIssuer,
}

// ---------- mTLS connection plumbing ----------

/// Per-connection info carried into request extensions via `Connected`.
#[derive(Debug, Clone)]
struct MtlsConnectInfo {
    addr: SocketAddr,
    principal: Option<Principal>,
}

/// A TLS stream tagged with the authenticated peer principal.
struct MtlsConn {
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    principal: Option<Principal>,
}

impl AsyncRead for MtlsConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_read(cx, buf)
    }
}

impl AsyncWrite for MtlsConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().tls).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_shutdown(cx)
    }
}

/// `Connected` is implemented on the *info* type axum extracts — it reads
/// the peer principal back out of the accepted connection.
impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, MtlsListener>>
    for MtlsConnectInfo
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, MtlsListener>) -> Self {
        Self {
            addr: *stream.remote_addr(),
            principal: stream.io().principal.clone(),
        }
    }
}

/// Listener that performs the TLS handshake per connection and resolves
/// the client certificate to a [`Principal`] before handing the stream
/// to axum.
struct MtlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl MtlsListener {
    async fn bind(tcp: TcpListener, config: ServerConfig) -> Self {
        Self {
            tcp,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        }
    }
}

impl axum::serve::Listener for MtlsListener {
    type Io = MtlsConn;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.tcp.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("tcp accept error: {e}");
                    continue;
                }
            };
            let acceptor = self.acceptor.clone();
            match acceptor.accept(stream).await {
                Ok(tls) => {
                    // Extract peer identity from the verified client cert.
                    let principal = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .and_then(|der| identity::principal_from_cert_der(der.as_ref()));
                    if principal.is_none() {
                        tracing::warn!("mtls peer {addr} presented no usable identity");
                    }
                    return (MtlsConn { tls, principal }, addr);
                }
                Err(e) => {
                    // Handshake failures (no cert, wrong CA, expired) are
                    // rejected at the TLS layer — never reach HTTP.
                    tracing::debug!("mtls handshake rejected from {addr}: {e}");
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

// ---------- TLS config ----------

fn load_tls(config: &Config) -> anyhow::Result<ServerConfig> {
    let cert_path = config
        .tls_cert
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("KEYDEN_TLS_CERT required for mTLS"))?;
    let key_path = config
        .tls_key
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("KEYDEN_TLS_KEY required for mTLS"))?;
    let ca_path = config
        .tls_client_ca
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("KEYDEN_TLS_CLIENT_CA required for mTLS"))?;

    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| anyhow::anyhow!("read {}: {e}", cert_path.display()))?;
    let key_pem =
        std::fs::read(key_path).map_err(|e| anyhow::anyhow!("read {}: {e}", key_path.display()))?;
    let ca_pem =
        std::fs::read(ca_path).map_err(|e| anyhow::anyhow!("read {}: {e}", ca_path.display()))?;

    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("parse server cert: {e}"))?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {}", cert_path.display());
    }
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| anyhow::anyhow!("parse server key: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("no private key in {}", key_path.display()))?;
    let key =
        PrivateKeyDer::try_from(key).map_err(|e| anyhow::anyhow!("unsupported key format: {e}"))?;

    // Client cert verification: trust only the configured CA.
    let mut roots = rustls::RootCertStore::empty();
    for ca in rustls_pemfile::certs(&mut ca_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("parse client CA: {e}"))?
    {
        roots
            .add(ca)
            .map_err(|e| anyhow::anyhow!("invalid CA cert: {e}"))?;
    }
    if roots.is_empty() {
        anyhow::bail!("no CA certificates in {}", ca_path.display());
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("client cert verifier: {e}"))?;

    Ok(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("tls config: {e}"))?,
    )
}

// ---------- App ----------

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = Config::from_env()?;

    let policies = policy::load_policies(&config.policy_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot load policies from {}: {e}",
            config.policy_dir.display()
        )
    })?;
    let lint_errors = policy::lint(&policies);
    if !lint_errors.is_empty() {
        for e in &lint_errors {
            tracing::error!("policy lint: {}", e);
        }
        anyhow::bail!(
            "refusing to start: {} policy lint error(s)",
            lint_errors.len()
        );
    }
    if policies.is_empty() {
        anyhow::bail!(
            "refusing to start: no policy files in {} — default-deny would block everything",
            config.policy_dir.display()
        );
    }
    tracing::info!(
        "loaded {} policy file(s) from {}",
        policies.len(),
        config.policy_dir.display()
    );

    let tokens = TokenIssuer::from_env().map_err(|e| anyhow::anyhow!("token issuer init: {e}"))?;
    if tokens.is_ephemeral() {
        tracing::warn!("no KEYDEN_SIGNING_KEY — ephemeral signing key (tokens die on restart)");
    }
    let audit = AuditLog::open(&config.audit_log).map_err(|e| {
        anyhow::anyhow!("cannot open audit log {}: {e}", config.audit_log.display())
    })?;
    tracing::info!("audit log: {}", config.audit_log.display());

    let state = Arc::new(AppState {
        config: config.clone(),
        policies,
        audit: Mutex::new(audit),
        tokens,
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/policy/status", get(policy_status))
        .route("/v1/whoami", get(whoami))
        .route("/v1/token", axum::routing::post(issue_token))
        .route("/.well-known/jwks.json", get(jwks))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            request_id_middleware,
        ))
        .with_state(state);

    let listener = TcpListener::bind(config.bind).await?;
    tracing::info!("keyden-server listening on {}", config.bind);

    if config.tls_enabled() {
        let tls = load_tls(&config)?;
        let mtls = MtlsListener::bind(listener, tls).await;
        tracing::info!("mTLS enabled — client certs required");
        axum::serve(
            mtls,
            app.into_make_service_with_connect_info::<MtlsConnectInfo>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    } else {
        tracing::warn!(
            "TLS not configured — PLAINTEXT DEV MODE. \
             Set KEYDEN_TLS_CERT/KEY/CLIENT_CA for mTLS (ADR-0008)."
        );
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }
    tracing::info!("shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

/// Attach a request ID, resolve peer identity (mTLS cert → Principal,
/// plaintext → dev principal), audit, and echo the ID back.
async fn request_id_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
    req.extensions_mut().insert(request_id.clone());

    // Identity: mTLS peer principal, else dev-mode principal (plaintext).
    let peer = req
        .extensions()
        .get::<ConnectInfo<MtlsConnectInfo>>()
        .map(|c| (c.0.addr, c.0.principal.clone()));
    let principal = peer
        .as_ref()
        .and_then(|(_, p)| p.clone())
        .unwrap_or_else(dev_principal);
    req.extensions_mut().insert(principal.clone());

    let mut event = AuditEvent::new("http.request");
    event.request_id = Some(request_id.clone());
    event.principal_id = Some(principal.id.clone());
    event.principal_type = Some(format!("{:?}", principal.principal_type));
    event
        .extra
        .insert("method".into(), req.method().to_string());
    event
        .extra
        .insert("path".into(), req.uri().path().to_string());
    if let Some((addr, _)) = peer {
        event.extra.insert("remote".into(), addr.to_string());
    }
    let _ = state.audit.lock().await.append(event);

    let mut resp = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// Dev-mode principal for plaintext local development — mirrors the CLI.
fn dev_principal() -> Principal {
    use keyden_types::PrincipalType;
    use std::collections::BTreeMap;
    let mut attributes = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if let Some(rest) = k.strip_prefix("KEYDEN_ATTR_") {
            attributes.insert(rest.to_lowercase(), v);
        }
    }
    Principal {
        id: std::env::var("KEYDEN_PRINCIPAL_ID").unwrap_or_else(|_| "dev".into()),
        principal_type: match std::env::var("KEYDEN_PRINCIPAL_TYPE")
            .unwrap_or_else(|_| "workload".into())
            .as_str()
        {
            "agent" => PrincipalType::Agent,
            "human" => PrincipalType::Human,
            _ => PrincipalType::Workload,
        },
        attributes,
    }
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "status": "ready",
        "policies": state.policies.len(),
        "audit_log": state.config.audit_log.display().to_string(),
        "mtls": state.config.tls_enabled(),
    }))
}

async fn whoami(
    axum::extract::Extension(principal): axum::extract::Extension<Principal>,
) -> Json<serde_json::Value> {
    Json(json!({
        "id": principal.id,
        "type": format!("{:?}", principal.principal_type),
        "attributes": principal.attributes,
    }))
}

/// POST /v1/token — issue a short-lived JWT for the authenticated
/// principal (mTLS peer, or dev principal in plaintext mode).
async fn issue_token(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(principal): axum::extract::Extension<Principal>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    match state.tokens.issue(&principal) {
        Ok(token) => {
            let mut event = AuditEvent::new("token.issue");
            event.principal_id = Some(principal.id.clone());
            event.principal_type = Some(format!("{:?}", principal.principal_type));
            let _ = state.audit.lock().await.append(event);
            Ok(Json(json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 900,
            })))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": {"code": "INTERNAL", "message": e.to_string()}})),
        )),
    }
}

/// GET /.well-known/jwks.json — public keys for token verification.
async fn jwks(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(state.tokens.jwks())
}

async fn metrics() -> &'static str {
    // Sprint 9+: real Prometheus exposition.
    "# keyden placeholder metrics\n"
}

async fn policy_status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "policy_dir": state.config.policy_dir.display().to_string(),
        "files_loaded": state.policies.len(),
        "file_names": state.policies.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
    }))
}
