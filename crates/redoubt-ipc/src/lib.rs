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
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{anyhow, Result};
use redoubt_core::{
    now_ms, Alert, AllowRule, AllowRuleKind, AuditRecord, BaselineReport, Decision, FeedbackRecord,
    DoctorReport, FeedbackVerdict, Incident, IncidentStatus, Policy, PolicyPreviewReport,
    PolicyVersion, QuarantineRecord, StrategicAssessment,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Bumped when the wire shape changes incompatibly. Reported in [`StatusReport`] so a controller
/// can refuse to talk to a daemon it does not understand.
pub const PROTOCOL_VERSION: u32 = 2;

static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Where an authenticated controller request entered the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandOrigin {
    Local,
    Cloud,
    Internal,
}

/// Authorization role asserted by the trusted local transport or authenticated control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControllerRole {
    Reader,
    Responder,
    PolicyAdmin,
    Administrator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Json,
    Csv,
    SupportBundle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineAction {
    Show,
    Freeze,
    Unfreeze,
    Reset,
    Rebuild,
}

/// Authenticated metadata carried alongside a command inside the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandContext {
    pub request_id: String,
    pub actor: String,
    pub role: ControllerRole,
    pub origin: CommandOrigin,
    pub issued_ms: u64,
    /// Remote deadline used for replay/freshness checks. Local/internal requests have no deadline.
    pub expires_ms: Option<u64>,
}

/// A command plus the authenticated context used for authorization and audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRequest {
    pub context: CommandContext,
    pub command: Command,
}

impl CommandRequest {
    /// Build a request for an owner-authenticated local controller.
    pub fn local(actor: impl Into<String>, command: Command) -> Self {
        let now = now_ms();
        CommandRequest {
            context: CommandContext {
                request_id: format!(
                    "local-{}-{now}-{}",
                    std::process::id(),
                    REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ),
                actor: actor.into(),
                role: ControllerRole::Administrator,
                origin: CommandOrigin::Local,
                issued_ms: now,
                expires_ms: None,
            },
            command,
        }
    }

    /// Build an internal request such as the cloud heartbeat status probe.
    pub fn internal(actor: impl Into<String>, command: Command) -> Self {
        let now = now_ms();
        CommandRequest {
            context: CommandContext {
                request_id: format!(
                    "internal-{}-{now}-{}",
                    std::process::id(),
                    REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ),
                actor: actor.into(),
                role: ControllerRole::Administrator,
                origin: CommandOrigin::Internal,
                issued_ms: now,
                expires_ms: None,
            },
            command,
        }
    }

    /// Build a request whose controller identity and role were asserted by the authenticated mTLS
    /// control plane. Freshness and replay checks are performed by daemon state before dispatch.
    pub fn cloud(
        request_id: String,
        actor: String,
        role: ControllerRole,
        issued_ms: u64,
        expires_ms: u64,
        command: Command,
    ) -> Self {
        CommandRequest {
            context: CommandContext {
                request_id,
                actor,
                role,
                origin: CommandOrigin::Cloud,
                issued_ms,
                expires_ms: Some(expires_ms),
            },
            command,
        }
    }

    /// Verify role-based access for this request.
    pub fn authorize(&self) -> Result<()> {
        if self.context.role.allows(&self.command) {
            Ok(())
        } else {
            Err(anyhow!(
                "controller role {:?} is not authorized for {}",
                self.context.role,
                self.command.audit_name()
            ))
        }
    }
}

impl ControllerRole {
    pub fn allows(self, command: &Command) -> bool {
        match command {
            Command::Status
            | Command::GetPolicy
            | Command::Decisions { .. }
            | Command::Alerts { .. }
            | Command::Incidents { .. }
            | Command::Incident { .. }
            | Command::Audit { .. }
            | Command::Doctor
            | Command::Export { .. }
            | Command::Strategy { .. }
            | Command::QuarantineList { .. }
            | Command::QuarantineShow { .. }
            | Command::AllowList
            | Command::Baseline {
                action: BaselineAction::Show,
            } => true,
            Command::Kill { .. }
            | Command::IncidentUpdate { .. }
            | Command::Feedback { .. }
            | Command::QuarantineRestore { .. }
            | Command::QuarantineDelete { .. } => {
                matches!(self, ControllerRole::Responder | ControllerRole::Administrator)
            }
            Command::SetPolicy(_)
            | Command::PolicyPreview { .. }
            | Command::AllowAdd { .. }
            | Command::AllowDelete { .. }
            | Command::PauseEnforcement { .. }
            | Command::ResumeEnforcement
            | Command::Baseline { .. } => {
                matches!(self, ControllerRole::PolicyAdmin | ControllerRole::Administrator)
            }
            Command::PolicyHistory { .. } => true,
            Command::RollbackPolicy { .. } => {
                matches!(self, ControllerRole::PolicyAdmin | ControllerRole::Administrator)
            }
        }
    }
}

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
    /// Inspect versioned policy activations.
    PolicyHistory { limit: usize },
    /// Reactivate a prior policy as a new version.
    RollbackPolicy { version: i64 },
    /// The most recent decisions the brain has made, newest last.
    Decisions { limit: usize },
    /// The most recent MITRE ATT&CK alerts the detection engine raised, newest last.
    Alerts { limit: usize },
    /// The most recent correlated incidents, newest last.
    Incidents { limit: usize },
    Incident { incident_id: u64 },
    IncidentUpdate {
        incident_id: u64,
        status: IncidentStatus,
        reason: String,
    },
    Feedback {
        incident_id: u64,
        verdict: FeedbackVerdict,
        reason: String,
    },
    QuarantineList {
        include_resolved: bool,
        limit: usize,
    },
    QuarantineShow { id: String },
    QuarantineRestore {
        id: String,
        destination: Option<String>,
    },
    QuarantineDelete { id: String },
    AllowList,
    AllowAdd {
        kind: AllowRuleKind,
        value: String,
        parent: Option<String>,
        reason: String,
        expires_ms: Option<u64>,
    },
    AllowDelete { id: String },
    Baseline { action: BaselineAction },
    PauseEnforcement { seconds: u64 },
    ResumeEnforcement,
    PolicyPreview { policy: Policy, limit: usize },
    /// Run daemon-side health and coverage diagnostics.
    Doctor,
    /// The most recent controller audit records, newest last.
    Audit { limit: usize },
    /// Export bounded evidence; support bundles are always redacted.
    Export {
        format: ExportFormat,
        limit: usize,
        redacted: bool,
    },
    /// The strategist's on-device assessment of one incident by id.
    Strategy { incident_id: u64 },
    /// Act on a verdict: terminate a process by pid. This is the command→action path the
    /// cloud console will reuse unchanged.
    Kill { pid: i32 },
}

impl Command {
    /// Stable, payload-free action name for logs and audit records.
    pub fn audit_name(&self) -> &'static str {
        match self {
            Command::Status => "status",
            Command::GetPolicy => "get_policy",
            Command::SetPolicy(_) => "set_policy",
            Command::PolicyHistory { .. } => "policy_history",
            Command::RollbackPolicy { .. } => "rollback_policy",
            Command::Decisions { .. } => "decisions",
            Command::Alerts { .. } => "alerts",
            Command::Incidents { .. } => "incidents",
            Command::Incident { .. } => "incident",
            Command::IncidentUpdate { .. } => "incident_update",
            Command::Feedback { .. } => "feedback",
            Command::QuarantineList { .. } => "quarantine_list",
            Command::QuarantineShow { .. } => "quarantine_show",
            Command::QuarantineRestore { .. } => "quarantine_restore",
            Command::QuarantineDelete { .. } => "quarantine_delete",
            Command::AllowList => "allow_list",
            Command::AllowAdd { .. } => "allow_add",
            Command::AllowDelete { .. } => "allow_delete",
            Command::Baseline { .. } => "baseline",
            Command::PauseEnforcement { .. } => "pause_enforcement",
            Command::ResumeEnforcement => "resume_enforcement",
            Command::PolicyPreview { .. } => "policy_preview",
            Command::Doctor => "doctor",
            Command::Audit { .. } => "audit",
            Command::Export { .. } => "export",
            Command::Strategy { .. } => "strategy",
            Command::Kill { .. } => "kill",
        }
    }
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
    PolicyHistory(Vec<PolicyVersion>),
    Decisions(Vec<Decision>),
    Alerts(Vec<Alert>),
    Incidents(Vec<Incident>),
    Incident(Incident),
    Feedback(FeedbackRecord),
    Quarantine(Vec<QuarantineRecord>),
    QuarantineItem(QuarantineRecord),
    AllowRules(Vec<AllowRule>),
    AllowRule(AllowRule),
    Baseline(BaselineReport),
    Paused { until_ms: u64 },
    PolicyPreview(PolicyPreviewReport),
    Doctor(DoctorReport),
    Audit(Vec<AuditRecord>),
    Export {
        format: ExportFormat,
        redacted: bool,
        content: String,
    },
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

/// OS-authenticated identity for a local controller connection.
#[derive(Debug, Clone)]
pub struct LocalPeer {
    pub actor: String,
    pub pid: Option<u32>,
}

/// One accepted local connection and the identity proven by the native transport.
pub struct AcceptedConnection {
    pub stream: ServerStream,
    pub peer: LocalPeer,
}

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
                prepare_owner_only_runtime_dir(dir)?;
            }
            remove_stale_socket(&path)?;
            let inner = tokio::net::UnixListener::bind(&path)?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Listener { inner, path })
        }
        #[cfg(windows)]
        {
            let name = pipe_name();
            let next = create_owner_only_pipe(&name, true)?;
            Ok(Listener {
                name,
                next: Some(next),
            })
        }
    }

    /// Wait for the next controller connection and return its stream.
    pub async fn accept(&mut self) -> Result<AcceptedConnection> {
        #[cfg(unix)]
        {
            let (stream, _addr) = self.inner.accept().await?;
            let cred = stream.peer_cred()?;
            let expected_uid = unsafe { libc::geteuid() };
            if cred.uid() != expected_uid {
                return Err(anyhow!(
                    "rejected local controller uid {} (daemon uid {})",
                    cred.uid(),
                    expected_uid
                ));
            }
            Ok(AcceptedConnection {
                stream,
                peer: LocalPeer {
                    actor: format!("uid:{}", cred.uid()),
                    pid: cred.pid().map(|pid| pid as u32),
                },
            })
        }
        #[cfg(windows)]
        {
            // A named pipe serves one client per instance: connect the current instance, then create
            // the next one ready for the following client before handing this one back.
            let server = self
                .next
                .take()
                .ok_or_else(|| anyhow!("named-pipe listener not initialized"))?;
            server.connect().await?;
            self.next = Some(create_owner_only_pipe(&self.name, false)?);
            Ok(AcceptedConnection {
                stream: server,
                peer: LocalPeer {
                    actor: format!(
                        "windows-user:{}",
                        std::env::var("USERNAME").unwrap_or_else(|_| "unknown".into())
                    ),
                    pid: None,
                },
            })
        }
    }
}

#[cfg(windows)]
fn create_owner_only_pipe(
    name: &str,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut security = WindowsPipeSecurity::owner_only()?;
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: `security` owns a valid SECURITY_ATTRIBUTES and descriptor for the duration of the
    // CreateNamedPipeW call. Windows copies the descriptor into the new kernel object.
    unsafe {
        options
            .create_with_security_attributes_raw(name, security.attributes_ptr())
            .map_err(Into::into)
    }
}

#[cfg(windows)]
struct WindowsPipeSecurity {
    descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
    attributes: windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
}

#[cfg(windows)]
impl WindowsPipeSecurity {
    fn owner_only() -> Result<Self> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };

        // Protected DACL: full control only for the object's owner and LocalSystem. The owner is
        // assigned from the daemon's token when CreateNamedPipeW creates the object.
        let sddl: Vec<u16> = "D:P(A;;GA;;;OW)(A;;GA;;;SY)\0".encode_utf16().collect();
        let mut descriptor = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let attributes = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        Ok(WindowsPipeSecurity {
            descriptor,
            attributes,
        })
    }

    fn attributes_ptr(&mut self) -> *mut core::ffi::c_void {
        (&mut self.attributes as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast()
    }
}

#[cfg(windows)]
impl Drop for WindowsPipeSecurity {
    fn drop(&mut self) {
        if !self.descriptor.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.descriptor.cast());
            }
        }
    }
}

#[cfg(unix)]
fn prepare_owner_only_runtime_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    std::fs::create_dir_all(dir)?;
    let metadata = std::fs::symlink_metadata(dir)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(anyhow!("runtime path is not a real directory: {}", dir.display()));
    }
    let expected_uid = unsafe { libc::geteuid() };
    if metadata.uid() != expected_uid {
        return Err(anyhow!(
            "runtime directory {} is owned by uid {}, expected {}",
            dir.display(),
            metadata.uid(),
            expected_uid
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
fn remove_stale_socket(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(anyhow!(
                "refusing to replace non-socket command endpoint: {}",
                path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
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
            Response::Audit(vec![AuditRecord {
                ts_ms: 1,
                request_id: "req-1".into(),
                actor: "uid:501".into(),
                role: "administrator".into(),
                origin: "local".into(),
                action: "status".into(),
                success: true,
                result: "ok".into(),
            }]),
            Response::Export {
                format: ExportFormat::Json,
                redacted: false,
                content: "{}".into(),
            },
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
            Response::Incident(Incident {
                id: 2,
                first_ms: 1,
                last_ms: 2,
                subject: "/tmp/y".into(),
                pid: None,
                techniques: vec![],
                alert_count: 0,
                max_severity: redoubt_core::Severity::Low,
                score: 0.1,
                rationale: "note".into(),
                status: IncidentStatus::Acknowledged,
                actions: vec!["reviewed".into()],
            }),
            Response::Feedback(FeedbackRecord {
                id: "feedback-1".into(),
                incident_id: 2,
                verdict: FeedbackVerdict::Benign,
                reason: "known tool".into(),
                actor: "test".into(),
                created_ms: 1,
            }),
            Response::Quarantine(vec![QuarantineRecord {
                id: "q-1".into(),
                original_path: "/tmp/y".into(),
                quarantine_path: "/tmp/q/y".into(),
                sha256: "0".repeat(64),
                signature: redoubt_core::SignatureStatus::Unsigned,
                signer: None,
                quarantined_ms: 1,
                updated_ms: 1,
                incident_id: Some(2),
                decision_ts_ms: Some(1),
                original_mode: Some(0o755),
                state: redoubt_core::QuarantineState::Quarantined,
                action_result: "moved".into(),
            }]),
            Response::QuarantineItem(QuarantineRecord {
                id: "q-2".into(),
                original_path: "/tmp/z".into(),
                quarantine_path: "/tmp/q/z".into(),
                sha256: "1".repeat(64),
                signature: redoubt_core::SignatureStatus::Unknown,
                signer: None,
                quarantined_ms: 1,
                updated_ms: 2,
                incident_id: None,
                decision_ts_ms: None,
                original_mode: None,
                state: redoubt_core::QuarantineState::Deleted,
                action_result: "deleted".into(),
            }),
            Response::AllowRules(vec![AllowRule {
                id: "allow-1".into(),
                kind: AllowRuleKind::ExactPath,
                value: "/tmp/tool".into(),
                parent: None,
                reason: "known tool".into(),
                actor: "test".into(),
                created_ms: 1,
                expires_ms: None,
                enabled: true,
            }]),
            Response::AllowRule(AllowRule {
                id: "allow-2".into(),
                kind: AllowRuleKind::Signer,
                value: "team:TEST".into(),
                parent: None,
                reason: "known signer".into(),
                actor: "test".into(),
                created_ms: 1,
                expires_ms: Some(2),
                enabled: true,
            }),
            Response::Baseline(BaselineReport {
                total_launches: 5,
                unique_paths: 2,
                confidence: 0.5,
                frozen: true,
            }),
            Response::Paused { until_ms: 10 },
            Response::PolicyPreview(PolicyPreviewReport {
                evaluated_events: 10,
                current_denies: 2,
                proposed_denies: 3,
                newly_denied: 1,
                newly_allowed: 0,
            }),
            Response::Doctor(DoctorReport {
                generated_ms: 1,
                platform: "test".into(),
                checks: vec![redoubt_core::DoctorCheck {
                    id: "daemon".into(),
                    level: redoubt_core::DoctorLevel::Pass,
                    summary: "ok".into(),
                    detail: "running".into(),
                    remediation: None,
                }],
            }),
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
            Response::PolicyHistory(vec![PolicyVersion {
                version: 1,
                activated_ms: 1,
                actor: "test".into(),
                active: true,
                policy: Policy::default(),
            }]),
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
            Command::PolicyHistory { limit: 5 },
            Command::RollbackPolicy { version: 1 },
            Command::Decisions { limit: 5 },
            Command::Alerts { limit: 5 },
            Command::Incidents { limit: 5 },
            Command::Incident { incident_id: 1 },
            Command::IncidentUpdate {
                incident_id: 1,
                status: IncidentStatus::Acknowledged,
                reason: "reviewing".into(),
            },
            Command::Feedback {
                incident_id: 1,
                verdict: FeedbackVerdict::Malicious,
                reason: "confirmed".into(),
            },
            Command::QuarantineList {
                include_resolved: true,
                limit: 5,
            },
            Command::QuarantineShow { id: "q-1".into() },
            Command::QuarantineRestore {
                id: "q-1".into(),
                destination: Some("/tmp/restored".into()),
            },
            Command::QuarantineDelete { id: "q-1".into() },
            Command::AllowList,
            Command::AllowAdd {
                kind: AllowRuleKind::ExactPath,
                value: "/tmp/tool".into(),
                parent: None,
                reason: "known".into(),
                expires_ms: None,
            },
            Command::AllowDelete {
                id: "allow-1".into(),
            },
            Command::Baseline {
                action: BaselineAction::Freeze,
            },
            Command::PauseEnforcement { seconds: 30 },
            Command::ResumeEnforcement,
            Command::PolicyPreview {
                policy: Policy::default(),
                limit: 100,
            },
            Command::Doctor,
            Command::Audit { limit: 5 },
            Command::Export {
                format: ExportFormat::SupportBundle,
                limit: 5,
                redacted: true,
            },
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

    #[test]
    fn roles_are_scoped_to_their_jobs() {
        assert!(ControllerRole::Reader.allows(&Command::Status));
        assert!(ControllerRole::Reader.allows(&Command::Doctor));
        assert!(!ControllerRole::Reader.allows(&Command::Kill { pid: 7 }));
        assert!(ControllerRole::Responder.allows(&Command::Kill { pid: 7 }));
        assert!(ControllerRole::Responder.allows(&Command::QuarantineDelete { id: "q".into() }));
        assert!(!ControllerRole::Responder.allows(&Command::AllowAdd {
            kind: AllowRuleKind::ExactPath,
            value: "/tmp/tool".into(),
            parent: None,
            reason: "test".into(),
            expires_ms: None,
        }));
        assert!(!ControllerRole::Responder.allows(&Command::SetPolicy(Policy::default())));
        assert!(ControllerRole::PolicyAdmin.allows(&Command::SetPolicy(Policy::default())));
        assert!(ControllerRole::PolicyAdmin.allows(&Command::RollbackPolicy { version: 1 }));
        assert!(!ControllerRole::PolicyAdmin.allows(&Command::Kill { pid: 7 }));
        assert!(ControllerRole::PolicyAdmin.allows(&Command::Baseline {
            action: BaselineAction::Freeze,
        }));
        assert!(ControllerRole::Administrator.allows(&Command::Kill { pid: 7 }));
        assert!(ControllerRole::Administrator.allows(&Command::SetPolicy(Policy::default())));
    }
}
