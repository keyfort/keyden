//! keyden-server — the broker daemon.
//!
//! Phase A + sprint 2: config, mTLS workload identity (ADR-0008),
//! audit log, graceful shutdown, request IDs. Data plane
//! (`/v1/inject`, `/v1/proxy`) lands in sprints 5–8.

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    response::Response,
    routing::get,
    Json, Router,
};
use keyden_connectors::{Connector, ConnectorError, ConnectorRegistry, StaticConnector};
use keyden_core::{
    audit::AuditEvent,
    audit_log::AuditLog,
    identity, policy,
    policy::{Delivery, EvalContext},
    token::TokenIssuer,
};
use keyden_types::{Operation, Principal, RequestContext, SecretRef};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::rustls::{self, ServerConfig};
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
    connectors: ConnectorRegistry,
}

/// Build the connector registry from compiled-in features. `static/`
/// is always present (dev/bootstrap); cloud backends activate when
/// their env config exists AND the feature is compiled in — a missing
/// feature with configured env is a loud warning, not a silent skip.
async fn build_registry() -> anyhow::Result<ConnectorRegistry> {
    // `mut` is only needed when connector features are compiled in.
    #[allow(unused_mut)]
    let mut connectors: Vec<Box<dyn Connector>> = vec![Box::new(StaticConnector)];

    #[cfg(feature = "aws-sm")]
    match keyden_connectors::aws_sm::AwsSmConnector::new().await {
        Ok(c) => {
            tracing::info!("connector enabled: aws-sm");
            connectors.push(Box::new(c));
        }
        Err(e) => tracing::warn!("aws-sm connector disabled: {e}"),
    }
    #[cfg(not(feature = "aws-sm"))]
    if std::env::var("KEYDEN_AWS_REGION").is_ok() || std::env::var("AWS_REGION").is_ok() {
        tracing::warn!("AWS_* env set but server built without `aws-sm` feature");
    }

    #[cfg(feature = "hashicorp-vault")]
    if std::env::var("KEYDEN_VAULT_ADDR").is_ok() {
        match keyden_connectors::vault::VaultConnector::new() {
            Ok(c) => {
                tracing::info!("connector enabled: vault");
                connectors.push(Box::new(c));
            }
            Err(e) => tracing::warn!("vault connector disabled: {e}"),
        }
    }
    #[cfg(not(feature = "hashicorp-vault"))]
    if std::env::var("KEYDEN_VAULT_ADDR").is_ok() {
        tracing::warn!("KEYDEN_VAULT_ADDR set but server built without `hashicorp-vault` feature");
    }

    Ok(ConnectorRegistry::new(connectors))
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

    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("tls config: {e}"))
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

    let connectors = build_registry().await?;
    let state = Arc::new(AppState {
        config: config.clone(),
        policies,
        audit: Mutex::new(audit),
        tokens,
        connectors,
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/policy/status", get(policy_status))
        .route("/v1/whoami", get(whoami))
        .route("/v1/token", axum::routing::post(issue_token))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/v1/inject", axum::routing::post(inject))
        .route("/v1/list", axum::routing::post(list_secrets))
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
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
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

    // Source IP: mTLS peer addr, else plaintext ConnectInfo<SocketAddr>.
    let source_ip = peer.as_ref().map(|(a, _)| a.ip()).or_else(|| {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
    });
    let ctx = RequestContext {
        request_id: request_id.clone(),
        principal: principal.clone(),
        source_ip,
        timestamp: std::time::SystemTime::now(),
    };
    req.extensions_mut().insert(ctx);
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

// ---------- Data plane: inject + list ----------

/// Stripe-style error envelope: {"error": {"code", "message"}}.
fn api_error(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(json!({"error": {"code": code, "message": message.into()}})),
    )
}

/// Map a policy Decision to an HTTP error, or `None` to proceed.
fn decision_gate(d: &policy::Decision) -> Option<(StatusCode, Json<serde_json::Value>)> {
    match d.kind {
        policy::DecisionKind::Allow => None,
        policy::DecisionKind::RequireApproval => Some(api_error(
            StatusCode::FORBIDDEN,
            "APPROVAL_REQUIRED",
            format!("{} — request a grant via POST /v1/approvals", d.reason),
        )),
        policy::DecisionKind::Deny => Some(api_error(
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason.clone(),
        )),
    }
}

fn connector_err(e: ConnectorError) -> (StatusCode, Json<serde_json::Value>) {
    match e {
        ConnectorError::NotFound(m) => api_error(StatusCode::NOT_FOUND, "NOT_FOUND", m),
        ConnectorError::UnknownBackend(b) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("backend '{b}' not configured"),
        ),
        other => api_error(StatusCode::BAD_GATEWAY, "BACKEND_ERROR", other.to_string()),
    }
}

#[derive(Deserialize)]
struct InjectRequest {
    secret_ref: String,
    /// "json" (default) | "raw" | "env"
    format: Option<String>,
}

/// POST /v1/inject — fetch a secret and return it to the caller.
/// The caller decides what to do with it (env, file, in-process);
/// the broker's job ends at authorized, audited delivery.
async fn inject(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    Json(body): Json<InjectRequest>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let secret_ref = SecretRef::parse(&body.secret_ref)
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, "VALIDATION", e.to_string()))?;
    let format = body.format.as_deref().unwrap_or("json");
    if !["json", "raw", "env"].contains(&format) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("unknown format '{format}' — expected json|raw|env"),
        ));
    }

    let decision = policy::evaluate(
        &state.policies,
        &ctx.principal,
        &secret_ref,
        Operation::Read,
        Some(Delivery::Inject),
        &EvalContext {
            source_ip: ctx.source_ip,
            timestamp: ctx.timestamp,
        },
    );
    if let Some(err) = decision_gate(&decision) {
        audit_decision(&state, &ctx, "secret.inject.denied", &secret_ref, &decision).await;
        return Err(err);
    }

    let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("backend '{}' not configured", secret_ref.backend),
        )
    })?;
    let value = connector
        .fetch(&ctx, &secret_ref)
        .await
        .map_err(connector_err)?;

    let payload = format_secret_value(&value, format, &secret_ref)
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, "VALIDATION", e))?;

    audit_decision(&state, &ctx, "secret.inject", &secret_ref, &decision).await;
    tracing::info!(
        request_id = %ctx.request_id,
        secret = %secret_ref.as_full_with_version(),
        rule = decision.matched_rule.as_deref().unwrap_or("-"),
        "secret injected"
    );

    let mut resp = Json(json!({
        "object": "secret_value",
        "ref": secret_ref.as_full_with_version(),
        "fetched_at": time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        "value": payload,
    }))
    .into_response();
    let h = resp.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-broker-secret", HeaderValue::from_static("ephemeral"));
    Ok(resp)
}

#[derive(Deserialize)]
struct ListRequest {
    /// `backend/path/prefix` — backend is everything before the first `/`.
    prefix: String,
}

/// POST /v1/list — secret metadata under a prefix. NEVER returns values.
async fn list_secrets(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    Json(body): Json<ListRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let (backend, path) = body.prefix.split_once('/').ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "prefix must be 'backend/path'",
        )
    })?;
    if backend.is_empty() || path.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "empty backend or path",
        ));
    }
    let secret_ref = SecretRef {
        backend: backend.to_string(),
        path: path.to_string(),
        version: None,
    };

    let decision = policy::evaluate(
        &state.policies,
        &ctx.principal,
        &secret_ref,
        Operation::List,
        None,
        &EvalContext {
            source_ip: ctx.source_ip,
            timestamp: ctx.timestamp,
        },
    );
    if let Some(err) = decision_gate(&decision) {
        audit_decision(&state, &ctx, "secret.list.denied", &secret_ref, &decision).await;
        return Err(err);
    }

    let connector = state.connectors.get(backend).ok_or_else(|| {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("backend '{backend}' not configured"),
        )
    })?;
    let metas = connector.list(&ctx, path).await.map_err(connector_err)?;

    audit_decision(&state, &ctx, "secret.list", &secret_ref, &decision).await;
    Ok(Json(json!({
        "object": "list",
        "data": metas.iter().map(|m| json!({
            "name": m.name,
            "tags": m.tags,
            "last_rotated_at": m.last_rotated_at,
        })).collect::<Vec<_>>(),
        "has_more": false,
    })))
}

/// Serialize a fetched secret into the requested response format.
/// NEVER logs the value.
fn format_secret_value(
    value: &keyden_types::SecretValue,
    format: &str,
    secret_ref: &SecretRef,
) -> Result<serde_json::Value, String> {
    let bytes = value.expose();
    match format {
        "raw" => Ok(encode_value(bytes)),
        "json" => {
            // Prefer structured JSON when the secret is a JSON object;
            // otherwise fall back to the raw encoding.
            match serde_json::from_slice::<serde_json::Value>(bytes) {
                Ok(v) if v.is_object() || v.is_array() => Ok(v),
                _ => Ok(encode_value(bytes)),
            }
        }
        "env" => {
            let v: serde_json::Value = serde_json::from_slice(bytes)
                .map_err(|_| "format 'env' requires a JSON object secret".to_string())?;
            let obj = v
                .as_object()
                .ok_or_else(|| "format 'env' requires a JSON object secret".to_string())?;
            let mut lines = String::new();
            for (k, val) in obj {
                let s = val
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| val.to_string());
                lines.push_str(&format!("{k}={s}\n"));
            }
            if lines.is_empty() {
                return Err("format 'env': secret object is empty".into());
            }
            let _ = secret_ref;
            Ok(json!({"env": lines.trim_end()}))
        }
        _ => unreachable!("format validated earlier"),
    }
}

/// UTF-8 string when possible, base64 + encoding marker for binary.
fn encode_value(bytes: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(bytes) {
        Ok(s) => json!({"value": s}),
        Err(_) => {
            use base64::Engine;
            json!({
                "value": base64::engine::general_purpose::STANDARD.encode(bytes),
                "encoding": "base64",
            })
        }
    }
}

/// Audit a data-plane decision — records the access, never the value.
async fn audit_decision(
    state: &AppState,
    ctx: &RequestContext,
    event_type: &str,
    secret_ref: &SecretRef,
    decision: &policy::Decision,
) {
    let mut event = AuditEvent::new(event_type);
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event
        .extra
        .insert("secret_ref".into(), secret_ref.as_full_with_version());
    event
        .extra
        .insert("decision".into(), format!("{:?}", decision.kind));
    if let Some(r) = &decision.matched_rule {
        event.extra.insert("matched_rule".into(), r.clone());
    }
    if let Some(f) = &decision.policy_file {
        event.extra.insert("policy_file".into(), f.clone());
    }
    if let Some(ip) = ctx.source_ip {
        event.extra.insert("source_ip".into(), ip.to_string());
    }
    let _ = state.audit.lock().await.append(event);
}
