//! Outbound TLS transport (the `tls` feature).
//!
//! This is deliberately thin: it establishes a rustls client connection to the control plane and
//! then hands the encrypted stream to the very same [`crate::serve`] core the plain-TCP path uses.
//! The protocol above the socket is byte-for-byte identical — TLS is only the wrapper, which is the
//! whole point of "one protocol, two (or more) transports".
//!
//! Server authentication uses the webpki roots. **Client authentication (mTLS)** — the certificate
//! an agent presents at enrollment — is the production hardening step: wire a `ClientConfig` built
//! with `.with_client_auth_cert(chain, key)` from the enrollment-issued material here.

use std::future::Future;
use std::sync::Arc;

use anyhow::{Context, Result};
use redoubt_ipc::{Command, Response};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::info;

use crate::{serve, AgentIdentity, CloudConfig};

/// Build a rustls client config trusting the standard webpki root store (server-auth).
fn client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Dial the control plane over TLS and [`serve`] once (no reconnect). The daemon's reconnect loop
/// wraps this the same way [`crate::connect_and_serve`] wraps the plain-TCP path.
pub async fn connect_and_serve<F, Fut>(
    config: &CloudConfig,
    identity: AgentIdentity,
    handler: F,
) -> Result<()>
where
    F: Fn(Command) -> Fut,
    Fut: Future<Output = Response>,
{
    let host = config
        .server_name
        .clone()
        .unwrap_or_else(|| config.endpoint.split(':').next().unwrap_or_default().to_string());

    let tcp = TcpStream::connect(&config.endpoint)
        .await
        .with_context(|| format!("connecting to {}", config.endpoint))?;

    let connector = TlsConnector::from(client_config());
    let server_name = ServerName::try_from(host.clone())
        .with_context(|| format!("invalid TLS server name: {host}"))?;
    let stream = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake failed")?;
    info!(endpoint = %config.endpoint, server = %host, "TLS link established");

    serve(stream, identity, handler).await
}
