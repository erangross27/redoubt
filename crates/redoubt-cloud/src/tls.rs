//! Mandatory outbound mutual-TLS transport.
//!
//! This is deliberately thin: it establishes a rustls client connection to the control plane and
//! then hands the encrypted stream to the very same [`crate::serve`] core the plain-TCP path uses.
//! The protocol above the socket is byte-for-byte identical — TLS is only the wrapper, which is the
//! whole point of "one protocol, two (or more) transports".
//!
//! Server authentication uses the webpki roots plus an optional private CA. Client authentication
//! is mandatory and loads the endpoint-unique certificate issued during enrollment.

use std::future::Future;
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use anyhow::{Context, Result};
use redoubt_ipc::{CommandRequest, Response};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::info;

use crate::{serve, AgentIdentity, CloudConfig};

/// Build a fresh rustls configuration on every reconnect so certificate rotation takes effect
/// without restarting the endpoint.
fn client_config(config: &CloudConfig) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = &config.ca_certificate_path {
        let mut reader = BufReader::new(
            File::open(path).with_context(|| format!("opening CA bundle {}", path.display()))?,
        );
        for certificate in rustls_pemfile::certs(&mut reader) {
            roots
                .add(certificate.context("reading CA certificate")?)
                .context("invalid CA certificate")?;
        }
    }

    let mut certificate_reader = BufReader::new(
        File::open(&config.client_certificate_path).with_context(|| {
            format!(
                "opening client certificate {}",
                config.client_certificate_path.display()
            )
        })?,
    );
    let certificates = rustls_pemfile::certs(&mut certificate_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("reading client certificate chain")?;
    if certificates.is_empty() {
        anyhow::bail!("client certificate chain is empty");
    }
    let mut key_reader = BufReader::new(
        File::open(&config.client_private_key_path).with_context(|| {
            format!(
                "opening client private key {}",
                config.client_private_key_path.display()
            )
        })?,
    );
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .context("reading client private key")?
        .ok_or_else(|| anyhow::anyhow!("client private key file contains no supported key"))?;

    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(certificates, private_key)
            .context("client certificate and private key do not match")?,
    ))
}

/// Dial the control plane over TLS and [`serve`] once (no reconnect). The daemon's reconnect loop
/// wraps this the same way [`crate::connect_and_serve`] wraps the plain-TCP path.
pub async fn connect_once<F, Fut>(
    config: &CloudConfig,
    identity: AgentIdentity,
    handler: F,
) -> Result<()>
where
    F: Fn(CommandRequest) -> Fut,
    Fut: Future<Output = Response>,
{
    let host = config
        .server_name
        .clone()
        .unwrap_or_else(|| config.endpoint.split(':').next().unwrap_or_default().to_string());

    let tcp = TcpStream::connect(&config.endpoint)
        .await
        .with_context(|| format!("connecting to {}", config.endpoint))?;

    let connector = TlsConnector::from(client_config(config)?);
    let server_name = ServerName::try_from(host.clone())
        .with_context(|| format!("invalid TLS server name: {host}"))?;
    let stream = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake failed")?;
    info!(endpoint = %config.endpoint, server = %host, "TLS link established");

    serve(stream, identity, handler).await
}
