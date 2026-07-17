//! # Outbound cloud connector (Phase 4)
//!
//! The endpoint never listens on the internet — it **dials out**. This connector opens an outbound
//! connection to a control plane and then speaks the **exact same [`Command`]/[`Response`]
//! vocabulary** the local Unix socket does: the cloud sends `Command`s (status, kill, set-policy,
//! isolate-later) and the agent replies with `Response`s, and the agent also pushes periodic
//! telemetry upstream. [`serve`] remains stream-generic for isolated tests, but release builds expose
//! only the mutually authenticated TLS dialer; there is no plaintext network entrypoint.
//!
//! What the connector deliberately does *not* contain: any detection or decision logic. It is pure
//! transport. The `handler` it is given is the daemon's own command dispatch, so the cloud drives
//! the identical engine the CLI does.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Result};
use redoubt_ipc::{
    read_msg, write_msg, Command, CommandRequest, ControllerRole, Response, StatusReport,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tracing::{info, warn};

pub mod identity;
pub use identity::AgentIdentity;

pub mod tls;

/// How often the agent pushes an unsolicited telemetry heartbeat upstream.
pub const HEARTBEAT: Duration = Duration::from_secs(30);
/// Reconnect backoff bounds when the control-plane link drops.
const BACKOFF_MIN: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Configuration for the outbound link.
#[derive(Debug, Clone)]
pub struct CloudConfig {
    /// `host:port` of the control plane to dial.
    pub endpoint: String,
    /// TLS server name (defaults to the host part of `endpoint`). Only used with the `tls` feature.
    pub server_name: Option<String>,
    /// Where the persisted agent identity lives.
    pub identity_path: PathBuf,
    /// PEM certificate chain issued uniquely to this endpoint during enrollment.
    pub client_certificate_path: PathBuf,
    /// PEM private key corresponding to `client_certificate_path`.
    pub client_private_key_path: PathBuf,
    /// Optional private CA bundle for a self-hosted control plane.
    pub ca_certificate_path: Option<PathBuf>,
}

impl CloudConfig {
    /// Build a config from an endpoint and the runtime directory (for the identity file).
    pub fn new(endpoint: impl Into<String>, runtime_dir: &Path) -> Self {
        CloudConfig {
            endpoint: endpoint.into(),
            server_name: None,
            identity_path: runtime_dir.join("identity.json"),
            client_certificate_path: runtime_dir.join("cloud/client-cert.pem"),
            client_private_key_path: runtime_dir.join("cloud/client-key.pem"),
            ca_certificate_path: None,
        }
    }

    /// Refuse to start a cloud link without a unique client certificate and private key.
    pub fn validate(&self) -> Result<()> {
        if self.endpoint.trim().is_empty() {
            bail!("cloud endpoint is empty");
        }
        for (label, path) in [
            ("client certificate", &self.client_certificate_path),
            ("client private key", &self.client_private_key_path),
        ] {
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|e| anyhow::anyhow!("{label} {} is unavailable: {e}", path.display()))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                bail!("{label} must be a regular non-symlink file: {}", path.display());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.client_private_key_path)?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                bail!(
                    "client private key must be owner-only (chmod 600): {}",
                    self.client_private_key_path.display()
                );
            }
        }
        if let Some(path) = &self.ca_certificate_path {
            if !path.is_file() {
                bail!("CA certificate is unavailable: {}", path.display());
            }
        }
        Ok(())
    }
}

/// Agent → control-plane messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "up", content = "data", rename_all = "snake_case")]
pub enum Upstream {
    /// Sent once on connect: who this agent is (enrollment identity).
    Hello(AgentIdentity),
    /// A reply to a `Command` the control plane sent.
    Reply(Response),
    /// An unsolicited telemetry heartbeat.
    Telemetry(StatusReport),
}

/// Control-plane → agent messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "down", content = "data", rename_all = "snake_case")]
pub enum Downstream {
    /// A command asserted by the authenticated control plane, with bounded freshness and RBAC.
    Command(RemoteCommand),
}

/// Security envelope required around every remote command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCommand {
    pub request_id: String,
    pub controller_id: String,
    pub role: ControllerRole,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub command: Command,
}

impl RemoteCommand {
    pub fn into_request(self) -> CommandRequest {
        CommandRequest::cloud(
            self.request_id,
            self.controller_id,
            self.role,
            self.issued_ms,
            self.expires_ms,
            self.command,
        )
    }
}

/// Run the connector against an already-established stream, until the peer disconnects or errors.
///
/// `handler` is the daemon's command dispatch: it receives each `Command` from the control plane and
/// returns the `Response`. The same handler is used to source telemetry (a periodic `Status`), so
/// the connector needs nothing but the dispatch it is handed.
pub async fn serve<S, F, Fut>(stream: S, identity: AgentIdentity, handler: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(CommandRequest) -> Fut,
    Fut: Future<Output = Response>,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);

    // Announce ourselves (enrollment identity) before anything else.
    write_msg(&mut wr, &Upstream::Hello(identity.clone())).await?;
    info!(agent = %identity.agent_id, "cloud link established; sent hello");

    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await; // consume the immediate first tick so telemetry starts one period in

    loop {
        tokio::select! {
            incoming = read_msg::<_, Downstream>(&mut rd) => {
                match incoming? {
                    Some(Downstream::Command(remote)) => {
                        let response = handler(remote.into_request()).await;
                        write_msg(&mut wr, &Upstream::Reply(response)).await?;
                    }
                    None => {
                        info!("control plane closed the link");
                        return Ok(());
                    }
                }
            }
            _ = heartbeat.tick() => {
                if let Response::Status(s) = handler(CommandRequest::internal("cloud-heartbeat", Command::Status)).await {
                    write_msg(&mut wr, &Upstream::Telemetry(s)).await?;
                }
            }
        }
    }
}

/// Dial the control plane over mandatory mTLS and reconnect forever with exponential backoff.
pub async fn connect_and_serve<F, Fut>(config: CloudConfig, handler: F)
where
    F: Fn(CommandRequest) -> Fut + Clone,
    Fut: Future<Output = Response>,
{
    if let Err(e) = config.validate() {
        warn!(error = %e, "cloud connector disabled: secure mTLS configuration is incomplete");
        return;
    }
    let identity = match AgentIdentity::load_or_create(&config.identity_path) {
        Ok(identity) => identity,
        Err(e) => {
            warn!(error = %e, "cloud connector disabled: endpoint identity is unavailable");
            return;
        }
    };
    let mut backoff = BACKOFF_MIN;

    loop {
        match tls::connect_once(&config, identity.clone(), handler.clone()).await {
            Ok(()) => {
                backoff = BACKOFF_MIN; // reset on a successful connect
            }
            Err(e) => warn!(endpoint = %config.endpoint, error = %e, "mTLS cloud link failed"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Test-only plaintext dialer. It is not compiled into release builds.
#[cfg(test)]
pub async fn connect_once<F, Fut>(endpoint: &str, identity: AgentIdentity, handler: F) -> Result<()>
where
    F: Fn(CommandRequest) -> Fut,
    Fut: Future<Output = Response>,
{
    use anyhow::Context;
    use tokio::net::TcpStream;
    let stream = TcpStream::connect(endpoint)
        .await
        .with_context(|| format!("connecting to {endpoint}"))?;
    serve(stream, identity, handler).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::Policy;
    use redoubt_ipc::PROTOCOL_VERSION;
    use tokio::net::TcpListener;

    /// A canned command handler standing in for the daemon's dispatch.
    async fn fake_dispatch(request: CommandRequest) -> Response {
        match request.command {
            Command::Status => Response::Status(StatusReport {
                protocol_version: PROTOCOL_VERSION,
                agent_version: "test".into(),
                uptime_ms: 1,
                sensor: "poll".into(),
                model_id: Some("redoubt-linear-v1".into()),
                enforcement: "monitor".into(),
                events_seen: 5,
                decisions_made: 5,
                denies: 1,
                escalations: 2,
                alerts_raised: 3,
                incidents: 1,
                auto_kills: 0,
                baseline_total_launches: 10,
                baseline_confidence: 0.1,
            }),
            Command::Kill { pid } => Response::Killed { pid },
            Command::GetPolicy => Response::Policy(Policy::default()),
            _ => Response::Ok,
        }
    }

    fn remote(command: Command, request_id: &str) -> Downstream {
        let issued_ms = redoubt_core::now_ms();
        Downstream::Command(RemoteCommand {
            request_id: request_id.into(),
            controller_id: "controller-test".into(),
            role: ControllerRole::Administrator,
            issued_ms,
            expires_ms: issued_ms + 30_000,
            command,
        })
    }

    /// The end-to-end property of Phase 4: a *cloud controller* on the other end of a TCP socket
    /// drives the agent with the same `Command`s the CLI uses, and gets the same `Response`s — plus
    /// an unsolicited hello. This proves one protocol over a second (network) transport.
    #[tokio::test]
    async fn cloud_controller_drives_agent_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Agent side: dial out and serve using the fake dispatch.
        let agent = tokio::spawn(async move {
            let id = AgentIdentity {
                agent_id: "agent-test".into(),
                enrolled_ms: 1,
            };
            let _ = connect_once(&addr.to_string(), id, fake_dispatch).await;
        });

        // Control-plane side: accept, read hello, then drive the agent.
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = tokio::io::split(stream);
        let mut rd = BufReader::new(rd);

        // 1) hello arrives first.
        let hello: Upstream = read_msg(&mut rd).await.unwrap().unwrap();
        assert!(matches!(hello, Upstream::Hello(id) if id.agent_id == "agent-test"));

        // 2) send Status, expect a Status reply.
        write_msg(&mut wr, &remote(Command::Status, "test-status")).await.unwrap();
        let reply: Upstream = read_msg(&mut rd).await.unwrap().unwrap();
        match reply {
            Upstream::Reply(Response::Status(s)) => assert_eq!(s.alerts_raised, 3),
            other => panic!("expected status reply, got {other:?}"),
        }

        // 3) send Kill, expect Killed — the command→action path, now driven from the cloud.
        write_msg(&mut wr, &remote(Command::Kill { pid: 4242 }, "test-kill"))
            .await
            .unwrap();
        let reply: Upstream = read_msg(&mut rd).await.unwrap().unwrap();
        assert!(matches!(reply, Upstream::Reply(Response::Killed { pid: 4242 })));

        // Close the socket so the agent's read hits EOF and serve() returns. Both split halves must
        // drop — with tokio::io::split the underlying socket stays open until the last half is gone,
        // so dropping only the writer would leave the agent blocked on read forever.
        drop(wr);
        drop(rd);
        let _ = agent.await;
    }
}
