//! The Redoubt command protocol — one contract, two transports.
//!
//! [`Command`] and [`Response`] are the entire vocabulary a controller uses to drive the
//! daemon. Today the local [`Client`] speaks them over a Unix-domain socket; in Phase 4 the
//! cloud connector will pipe the *identical* messages over an outbound mTLS link. Because the
//! engine only ever sees these types — never a socket or a TLS session — "commands from the
//! web" is satisfied by construction, and the web console is free to be written in any language.
//!
//! Framing is newline-delimited JSON: human-readable, `nc`-debuggable, and trivial to
//! reimplement in another language. It can be swapped for protobuf later without touching the
//! [`Command`]/[`Response`] shapes.

use std::path::PathBuf;

use anyhow::{anyhow, Result};
use redoubt_core::{Alert, Decision, Incident, Policy, StrategicAssessment};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Bumped when the wire shape changes incompatibly. Reported in [`StatusReport`] so a controller
/// can refuse to talk to a daemon it does not understand.
pub const PROTOCOL_VERSION: u32 = 1;

/// A command sent from a controller (CLI now, cloud later) to the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Liveness + summary counters, including how much the brain has learned.
    Status,
    /// Fetch the active policy.
    GetPolicy,
    /// Replace the active policy (retunes the brain's rules on the fly).
    SetPolicy(Policy),
    /// The most recent decisions the brain has made, newest last.
    Decisions { limit: usize },
    /// The most recent MITRE ATT&CK alerts the detection engine raised, newest last.
    Alerts { limit: usize },
    /// The most recent correlated incidents, newest last.
    Incidents { limit: usize },
    /// The strategist's on-device assessment of one incident by id.
    Strategy { incident_id: u64 },
    /// Act on a verdict: terminate a process by pid. This is the command→action path the
    /// cloud console will reuse unchanged.
    Kill { pid: i32 },
}

/// A summary of daemon health and how settled the brain is on this host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub protocol_version: u32,
    pub agent_version: String,
    pub uptime_ms: u64,
    /// Which sensor is feeding the brain (`poll` in Phase 0, `esf` in Phase 1).
    pub sensor: String,
    /// The active trained model's id, or `None` if the brain is running rules+heuristic only.
    pub model_id: Option<String>,
    /// Enforcement mode: `monitor` (advisory) or `enforce` (autonomous kill).
    pub enforcement: String,
    pub events_seen: u64,
    pub decisions_made: u64,
    /// Decisions whose verdict was `Deny` (would-block).
    pub denies: u64,
    /// Decisions parked in the escalate band for the Tier-2 strategist.
    pub escalations: u64,
    /// Technique-tagged MITRE alerts raised by the detection engine.
    pub alerts_raised: u64,
    /// Correlated incidents tracked (open + finished).
    pub incidents: u64,
    /// Processes the brain autonomously terminated in `enforce` mode.
    pub auto_kills: u64,
    /// How many launches the adaptive baseline has folded in.
    pub baseline_total_launches: u64,
    /// 0..1 — how settled the brain is on this host.
    pub baseline_confidence: f32,
}

/// The daemon's reply to a [`Command`].
///
/// Adjacently tagged (`{"reply": …, "data": …}`) rather than internally tagged: variants like
/// `Decisions(Vec<…>)` and `Error(String)` carry a sequence/scalar payload, which an internal tag
/// cannot wrap. The extra `data` key keeps every variant serializable and the wire uniform.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "reply", content = "data", rename_all = "snake_case")]
pub enum Response {
    Status(StatusReport),
    Policy(Policy),
    Decisions(Vec<Decision>),
    Alerts(Vec<Alert>),
    Incidents(Vec<Incident>),
    Assessment(StrategicAssessment),
    Killed { pid: i32 },
    /// Generic success for commands with no payload (e.g. `SetPolicy`).
    Ok,
    /// The command was understood but failed; the string is a human-readable reason.
    Error(String),
}

/// The directory Redoubt keeps its runtime state in (socket, learned baseline).
pub fn runtime_dir() -> PathBuf {
    redoubt_core::home_dir().join(".redoubt")
}

/// Where the daemon listens and the CLI connects by default.
///
/// On Unix this is a filesystem socket path; on Windows the local transport is a named pipe and this
/// path is only used to derive state locations (the CLI connects via [`Client::connect_default`]).
pub fn default_socket_path() -> PathBuf {
    runtime_dir().join("redoubtd.sock")
}

/// The Windows named-pipe the daemon serves on (per-user, so two accounts don't collide).
#[cfg(windows)]
pub fn pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".into());
    format!(r"\\.\pipe\redoubtd-{user}")
}

/// Write one message as a single newline-terminated JSON line.
pub async fn write_msg<W, T>(w: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut buf = serde_json::to_vec(msg)?;
    buf.push(b'\n');
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Read one newline-delimited JSON message. `Ok(None)` means the peer closed the connection.
pub async fn read_msg<R, T>(r: &mut R) -> Result<Option<T>>
where
    R: AsyncBufRead + Unpin,
    T: DeserializeOwned,
{
    let mut line = String::new();
    let n = r.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let msg = serde_json::from_str(line.trim_end())
        .map_err(|e| anyhow!("malformed message: {e}"))?;
    Ok(Some(msg))
}

// ---------------------------------------------------------------------------------------------
// Local transport — one contract, the right native primitive per OS.
//
// The command protocol is byte-stream-agnostic (newline-delimited JSON over anything implementing
// tokio's `AsyncRead`/`AsyncWrite`), so the only platform-specific part is *establishing* the
// connection. On Unix that is a filesystem domain socket; on Windows it is a named pipe. Both are
// local-only, owner-scoped, and never listen on a network interface.
// ---------------------------------------------------------------------------------------------

/// The server side of one accepted controller connection (a `UnixStream` on Unix, a
/// `NamedPipeServer` on Windows). Implements `AsyncRead + AsyncWrite`.
#[cfg(unix)]
pub type ServerStream = tokio::net::UnixStream;
#[cfg(windows)]
pub type ServerStream = tokio::net::windows::named_pipe::NamedPipeServer;

/// The daemon's listener for controller connections.
pub struct Listener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    name: String,
    #[cfg(windows)]
    next: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
}

impl Listener {
    /// Bind the daemon's command endpoint at the platform default location.
    pub async fn bind_default() -> Result<Self> {
        #[cfg(unix)]
        {
            let path = default_socket_path();
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let _ = std::fs::remove_file(&path); // clear a stale socket from a previous run
            let inner = tokio::net::UnixListener::bind(&path)?;
            Ok(Listener { inner, path })
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let name = pipe_name();
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&name)?;
            Ok(Listener {
                name,
                next: Some(next),
            })
        }
    }

    /// Wait for the next controller connection and return its stream.
    pub async fn accept(&mut self) -> Result<ServerStream> {
        #[cfg(unix)]
        {
            let (stream, _addr) = self.inner.accept().await?;
            Ok(stream)
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            // A named pipe serves one client per instance: connect the current instance, then create
            // the next one ready for the following client before handing this one back.
            let server = self
                .next
                .take()
                .ok_or_else(|| anyhow!("named-pipe listener not initialized"))?;
            server.connect().await?;
            self.next = Some(ServerOptions::new().create(&self.name)?);
            Ok(server)
        }
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The client side of a connection to the daemon (`UnixStream` / `NamedPipeClient`).
#[cfg(unix)]
type ClientStream = tokio::net::UnixStream;
#[cfg(windows)]
type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// A local controller connection to the daemon. The cloud connector (Phase 4) is the same
/// request/response loop over a different transport.
pub struct Client {
    io: BufReader<ClientStream>,
}

impl Client {
    /// Connect to the daemon at the platform default endpoint (Unix socket / Windows named pipe).
    pub async fn connect_default() -> Result<Self> {
        #[cfg(unix)]
        {
            Self::connect(&default_socket_path()).await
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            let name = pipe_name();
            let stream = ClientOptions::new().open(&name).map_err(|e| {
                anyhow!("could not reach redoubtd at {name} ({e}). Is the daemon running?")
            })?;
            Ok(Client {
                io: BufReader::new(stream),
            })
        }
    }

    /// Connect to a daemon listening on a specific Unix socket `path` (for `--socket` / tests).
    #[cfg(unix)]
    pub async fn connect(path: &std::path::Path) -> Result<Self> {
        let stream = tokio::net::UnixStream::connect(path).await.map_err(|e| {
            anyhow!("could not reach redoubtd at {} ({e}). Is the daemon running?", path.display())
        })?;
        Ok(Client {
            io: BufReader::new(stream),
        })
    }

    /// Send one command and await its reply.
    pub async fn request(&mut self, cmd: &Command) -> Result<Response> {
        write_msg(&mut self.io, cmd).await?;
        read_msg(&mut self.io)
            .await?
            .ok_or_else(|| anyhow!("daemon closed the connection without replying"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::{DecisionSource, Verdict};

    /// Every `Response` variant must survive a JSON round-trip — the payload-carrying variants
    /// (`Decisions`, `Error`) are the ones an internal tag would silently break.
    #[test]
    fn every_response_variant_round_trips() {
        let decision = redoubt_core::Decision {
            ts_ms: 1,
            verdict: Verdict::Deny,
            score: 0.9,
            confidence: 0.5,
            reasons: vec!["because".into()],
            source: DecisionSource::Fused,
            escalate: false,
            pid: Some(42),
        };
        let alert = Alert {
            ts_ms: 1,
            rule_id: "exec_from_suspicious_dir".into(),
            title: "Execution from a staging directory".into(),
            severity: redoubt_core::Severity::Medium,
            mitre: Some("T1204".into()),
            detail: "detail".into(),
            pid: Some(42),
        };
        let variants = vec![
            Response::Ok,
            Response::Error("boom".into()),
            Response::Killed { pid: 42 },
            Response::Decisions(vec![decision]),
            Response::Alerts(vec![alert]),
            Response::Incidents(vec![Incident {
                id: 1,
                first_ms: 1,
                last_ms: 2,
                subject: "/tmp/x".into(),
                pid: Some(42),
                techniques: vec!["T1204".into(), "T1553".into()],
                alert_count: 2,
                max_severity: redoubt_core::Severity::High,
                score: 0.9,
                rationale: "note".into(),
                status: redoubt_core::IncidentStatus::Open,
                actions: vec![],
            }]),
            Response::Assessment(StrategicAssessment {
                incident_id: 1,
                attack_pattern: "Dropper establishing persistence".into(),
                killchain_stage: "Execution → Persistence".into(),
                objective: "Gain a durable foothold".into(),
                priority: redoubt_core::Priority::P1,
                confidence: 0.8,
                narrative: "note".into(),
                recommended_actions: vec!["kill".into()],
                proposed_rules: vec!["rule".into()],
            }),
            Response::Policy(Policy::default()),
        ];
        for v in &variants {
            let json = serde_json::to_string(v).expect("serialize");
            let back: Response = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(format!("{v:?}"), format!("{back:?}"));
        }
    }

    #[test]
    fn command_round_trips() {
        let cmds = vec![
            Command::Status,
            Command::GetPolicy,
            Command::Decisions { limit: 5 },
            Command::Alerts { limit: 5 },
            Command::Incidents { limit: 5 },
            Command::Strategy { incident_id: 1 },
            Command::Kill { pid: 7 },
            Command::SetPolicy(Policy::default()),
        ];
        for c in &cmds {
            let json = serde_json::to_string(c).expect("serialize");
            let back: Command = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(format!("{c:?}"), format!("{back:?}"));
        }
    }
}
