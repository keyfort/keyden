//! mTLS listener and certificate plumbing (ADR-0008).

use crate::config::Config;
use keyden_core::identity;
use keyden_types::Principal;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, ServerConfig};
use tokio_rustls::TlsAcceptor;

/// Per-connection info carried into request extensions via `Connected`.
#[derive(Debug, Clone)]
pub(crate) struct MtlsConnectInfo {
    pub(crate) addr: SocketAddr,
    pub(crate) principal: Option<Principal>,
    /// RFC 8705 `cnf.x5t#S256` — SHA-256 thumbprint (base64url, no
    /// pad) of the peer's DER certificate, when one was presented.
    pub(crate) cert_thumbprint: Option<String>,
}

/// SHA-256 thumbprint of a DER certificate, base64url-encoded without
/// padding — the `x5t#S256` value defined by RFC 8705.
pub(crate) fn cert_thumbprint_s256(der: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(der);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Request extension carrying the peer cert thumbprint (mTLS only) so
/// handlers like `/v1/token` can issuer sender-constrained tokens.
#[derive(Debug, Clone)]
pub(crate) struct CertThumbprint(pub String);

/// A TLS stream tagged with the authenticated peer principal.
pub(crate) struct MtlsConn {
    pub(crate) tls: tokio_rustls::server::TlsStream<TcpStream>,
    pub(crate) principal: Option<Principal>,
    pub(crate) cert_thumbprint: Option<String>,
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
            cert_thumbprint: stream.io().cert_thumbprint.clone(),
        }
    }
}

/// How long a client has to complete the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in progress at once. More wait in the kernel's queue.
const MAX_HANDSHAKES: usize = 256;

/// Listener that performs the TLS handshake and resolves the client
/// certificate to a [`Principal`] before handing the stream to axum.
///
/// Handshakes run beside each other and against a deadline, so a client that
/// connects and stays silent cannot keep others out.
pub(crate) struct MtlsListener {
    ready: mpsc::Receiver<(MtlsConn, SocketAddr)>,
    local_addr: std::io::Result<SocketAddr>,
    /// Stops accepting when the listener is dropped.
    _accepting: JoinSet<()>,
}

impl MtlsListener {
    pub(crate) fn new(tcp: TcpListener, config: ServerConfig) -> Self {
        let local_addr = tcp.local_addr();
        let (tx, ready) = mpsc::channel(MAX_HANDSHAKES);
        let mut accepting = JoinSet::new();
        accepting.spawn(accept_loop(tcp, TlsAcceptor::from(Arc::new(config)), tx));
        Self {
            ready,
            local_addr,
            _accepting: accepting,
        }
    }
}

async fn accept_loop(
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    ready: mpsc::Sender<(MtlsConn, SocketAddr)>,
) {
    let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
    loop {
        let slot = Arc::clone(&slots)
            .acquire_owned()
            .await
            .expect("the semaphore is never closed");
        let (stream, addr) = match tcp.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Usually out of file descriptors, which takes a moment.
                tracing::warn!("tcp accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, ready) = (acceptor.clone(), ready.clone());
        tokio::spawn(async move {
            // Failures (no cert, wrong CA, expired) never reach HTTP.
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    let _ = ready.send((identify(tls, addr), addr)).await;
                }
                Ok(Err(e)) => tracing::debug!("mtls handshake rejected from {addr}: {e}"),
                Err(_) => tracing::debug!("mtls handshake from {addr} took too long"),
            }
            drop(slot);
        });
    }
}

/// Read the peer's identity and certificate thumbprint (RFC 8705
/// sender-constraining) from the verified client certificate.
fn identify(tls: tokio_rustls::server::TlsStream<TcpStream>, addr: SocketAddr) -> MtlsConn {
    let cert = tls.get_ref().1.peer_certificates().and_then(<[_]>::first);
    let principal = cert.and_then(|der| identity::principal_from_cert_der(der));
    let cert_thumbprint = cert.map(|der| cert_thumbprint_s256(der));
    if principal.is_none() && cert_thumbprint.is_some() {
        tracing::warn!("client certificate from {addr} carries no usable identity");
    }
    MtlsConn {
        tls,
        principal,
        cert_thumbprint,
    }
}

impl axum::serve::Listener for MtlsListener {
    type Io = MtlsConn;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(connection) => connection,
            // The accept loop does not end while this listener is alive.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        match &self.local_addr {
            Ok(addr) => Ok(*addr),
            Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

// ---------- TLS config ----------

pub(crate) fn load_tls(config: &Config) -> anyhow::Result<ServerConfig> {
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

    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("parse server cert: {e}"))?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {}", cert_path.display());
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| anyhow::anyhow!("parse {}: {e}", key_path.display()))?;

    // Client cert verification: trust only the configured CA.
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(&ca_pem)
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
    // A certificate that is presented must be valid. One that is absent is
    // handled by `authn`, which rejects every call without a credential.
    // Requiring it here would lock out health probes, browsers, and
    // provider callbacks, none of which can present one.
    .allow_unauthenticated()
    .build()
    .map_err(|e| anyhow::anyhow!("client cert verifier: {e}"))?;

    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("tls config: {e}"))
}
