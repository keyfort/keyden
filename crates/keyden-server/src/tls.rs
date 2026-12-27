//! mTLS listener and certificate plumbing (ADR-0008).

use crate::config::Config;
use keyden_core::identity;
use keyden_types::Principal;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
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

/// Listener that performs the TLS handshake per connection and resolves
/// the client certificate to a [`Principal`] before handing the stream
/// to axum.
pub(crate) struct MtlsListener {
    pub(crate) tcp: TcpListener,
    pub(crate) acceptor: TlsAcceptor,
}

impl MtlsListener {
    pub(crate) async fn bind(tcp: TcpListener, config: ServerConfig) -> Self {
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
                    // Extract peer identity + cert thumbprint (RFC 8705
                    // sender-constraining) from the verified client cert.
                    let (principal, cert_thumbprint) = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .map(|der| {
                            (
                                identity::principal_from_cert_der(der.as_ref()),
                                Some(cert_thumbprint_s256(der.as_ref())),
                            )
                        })
                        .unwrap_or((None, None));
                    if principal.is_none() && cert_thumbprint.is_some() {
                        tracing::warn!("client certificate from {addr} carries no usable identity");
                    }
                    return (
                        MtlsConn {
                            tls,
                            principal,
                            cert_thumbprint,
                        },
                        addr,
                    );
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

// ---------- App ----------
