//! `redoubtctl` — the local controller for `redoubtd`.
//!
//! It is a thin mouth over [`redoubt_ipc`]: every subcommand becomes exactly one [`Command`],
//! and the reply is formatted for a human. The point worth noticing is that this binary contains
//! *no* Redoubt logic — it only speaks the protocol. When the cloud console arrives it will send
//! these same commands over a different transport, which is the whole design.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use redoubt_core::{
    now_ms, Alert, AllowRule, AllowRuleKind, AuditRecord, BaselineReport, Decision, EnforcementMode,
    DoctorCheck, DoctorLevel, DoctorReport, FeedbackVerdict, Incident, IncidentStatus,
    PolicyPreviewReport, PolicyVersion, Priority, QuarantineRecord, Severity, StrategicAssessment,
    Verdict,
};
use redoubt_ipc::{
    default_socket_path, runtime_dir, BaselineAction, Client, Command, ExportFormat, Response,
    StatusReport,
};

#[derive(Parser)]
#[command(
    name = "redoubtctl",
    about = "Control and inspect the Redoubt endpoint defense daemon",
    version
)]
struct Cli {
    /// Path to the daemon's command socket (Unix only; defaults to ~/.redoubt/redoubtd.sock). On
    /// Windows the controller connects to the daemon's named pipe and this flag is ignored.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show daemon health and how settled the brain is on this host.
    Status,
    /// List the brain's most recent allow/deny decisions.
    Decisions {
        /// How many to show (most recent).
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// List the most recent MITRE ATT&CK alerts the detection engine raised.
    Alerts {
        /// How many to show (most recent).
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// List the most recent correlated incidents (the specialist write-ups).
    Incidents {
        /// How many to show (most recent).
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Inspect or change one incident's lifecycle.
    Incident {
        #[command(subcommand)]
        action: IncidentAction,
    },
    /// Inspect or safely restore/delete quarantined files.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Manage narrow allow rules for known false positives.
    Allow {
        #[command(subcommand)]
        action: AllowAction,
    },
    /// Label an incident benign or malicious and update adaptive learning.
    Feedback {
        incident_id: u64,
        #[arg(value_enum)]
        verdict: FeedbackArg,
        #[arg(long)]
        reason: String,
    },
    /// Inspect, freeze, reset, or rebuild the adaptive host baseline.
    Baseline {
        #[command(subcommand)]
        action: BaselineActionArg,
    },
    /// Temporarily suspend autonomous enforcement; it resumes automatically.
    Pause {
        /// Pause duration in seconds (maximum 24 hours).
        seconds: u64,
    },
    /// End a temporary enforcement pause immediately.
    Resume,
    /// Diagnose daemon health, persistence, permissions, tools, and coverage gaps.
    Doctor {
        /// Emit a machine-readable JSON report.
        #[arg(long)]
        json: bool,
    },
    /// List authenticated controller actions and rejected attempts.
    Audit {
        /// How many records to show (most recent).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Export bounded evidence as JSON/CSV, or create a redacted support bundle.
    Export {
        #[arg(long, value_enum, default_value_t = ExportArg::Json)]
        format: ExportArg,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 1_000)]
        limit: usize,
        /// Redact paths, command lines, and narrative evidence.
        #[arg(long)]
        redacted: bool,
    },
    /// Ask the on-device strategist to assess an incident by id.
    Strategy {
        /// The incident id (from `redoubtctl incidents`).
        incident_id: u64,
    },
    /// Inspect or update the active policy.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Terminate a process by pid — the command→action path the brain's verdicts drive.
    Kill {
        pid: i32,
    },
    /// Show or set the enforcement mode: `monitor` (advisory) or `enforce` (autonomous kill).
    Mode {
        /// Omit to print the current mode; pass `monitor` or `enforce` to change it.
        #[arg(value_parser = ["monitor", "enforce"])]
        set: Option<String>,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Print the active policy as JSON.
    Get,
    /// Replace the active policy from a JSON file.
    Set {
        /// Path to a policy JSON file.
        file: PathBuf,
    },
    /// Show recent durable policy versions.
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Reactivate a prior policy version.
    Rollback { version: i64 },
    /// Compare a candidate policy against retained history without activating it.
    Preview {
        file: PathBuf,
        #[arg(long, default_value_t = 10_000)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum IncidentAction {
    Show { incident_id: u64 },
    Acknowledge {
        incident_id: u64,
        #[arg(long)]
        reason: String,
    },
    Dismiss {
        incident_id: u64,
        #[arg(long)]
        reason: String,
    },
    Contain {
        incident_id: u64,
        #[arg(long)]
        reason: String,
    },
    Reopen {
        incident_id: u64,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    List {
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    Show { id: String },
    Restore {
        id: String,
        #[arg(long)]
        destination: Option<PathBuf>,
    },
    Delete { id: String },
}

#[derive(Subcommand)]
enum AllowAction {
    List,
    Add {
        #[arg(long, value_enum)]
        kind: AllowKindArg,
        #[arg(long)]
        value: String,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        reason: String,
        /// Optional lifetime in hours (maximum 8760 / one year).
        #[arg(long)]
        expires_hours: Option<u64>,
    },
    Delete { id: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FeedbackArg {
    Benign,
    Malicious,
}

impl From<FeedbackArg> for FeedbackVerdict {
    fn from(value: FeedbackArg) -> Self {
        match value {
            FeedbackArg::Benign => FeedbackVerdict::Benign,
            FeedbackArg::Malicious => FeedbackVerdict::Malicious,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AllowKindArg {
    Sha256,
    Signer,
    ExactPath,
    ParentChild,
}

impl From<AllowKindArg> for AllowRuleKind {
    fn from(value: AllowKindArg) -> Self {
        match value {
            AllowKindArg::Sha256 => AllowRuleKind::Sha256,
            AllowKindArg::Signer => AllowRuleKind::Signer,
            AllowKindArg::ExactPath => AllowRuleKind::ExactPath,
            AllowKindArg::ParentChild => AllowRuleKind::ParentChild,
        }
    }
}

#[derive(Subcommand)]
enum BaselineActionArg {
    Show,
    Freeze,
    Unfreeze,
    Reset,
    Rebuild,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportArg {
    Json,
    Csv,
    SupportBundle,
}

impl From<ExportArg> for ExportFormat {
    fn from(value: ExportArg) -> Self {
        match value {
            ExportArg::Json => ExportFormat::Json,
            ExportArg::Csv => ExportFormat::Csv,
            ExportArg::SupportBundle => ExportFormat::SupportBundle,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Doctor { json } = &cli.command {
        let healthy = run_doctor(cli.socket.clone(), *json).await?;
        if !healthy {
            std::process::exit(1);
        }
        return Ok(());
    }
    let mut client = open_client(cli.socket).await?;

    match cli.command {
        Cmd::Status => {
            if let Response::Status(s) = send(&mut client, Command::Status).await? {
                print_status(&s);
            }
        }
        Cmd::Decisions { limit } => {
            if let Response::Decisions(d) = send(&mut client, Command::Decisions { limit }).await? {
                print_decisions(&d);
            }
        }
        Cmd::Alerts { limit } => {
            if let Response::Alerts(a) = send(&mut client, Command::Alerts { limit }).await? {
                print_alerts(&a);
            }
        }
        Cmd::Incidents { limit } => {
            if let Response::Incidents(i) = send(&mut client, Command::Incidents { limit }).await? {
                print_incidents(&i);
            }
        }
        Cmd::Incident { action } => {
            let command = match action {
                IncidentAction::Show { incident_id } => Command::Incident { incident_id },
                IncidentAction::Acknowledge {
                    incident_id,
                    reason,
                } => Command::IncidentUpdate {
                    incident_id,
                    status: IncidentStatus::Acknowledged,
                    reason,
                },
                IncidentAction::Dismiss {
                    incident_id,
                    reason,
                } => Command::IncidentUpdate {
                    incident_id,
                    status: IncidentStatus::Dismissed,
                    reason,
                },
                IncidentAction::Contain {
                    incident_id,
                    reason,
                } => Command::IncidentUpdate {
                    incident_id,
                    status: IncidentStatus::Contained,
                    reason,
                },
                IncidentAction::Reopen {
                    incident_id,
                    reason,
                } => Command::IncidentUpdate {
                    incident_id,
                    status: IncidentStatus::Open,
                    reason,
                },
            };
            if let Response::Incident(incident) = send(&mut client, command).await? {
                print_incident(&incident);
            }
        }
        Cmd::Quarantine { action } => match action {
            QuarantineAction::List { all, limit } => {
                if let Response::Quarantine(items) = send(
                    &mut client,
                    Command::QuarantineList {
                        include_resolved: all,
                        limit,
                    },
                )
                .await?
                {
                    print_quarantine(&items);
                }
            }
            QuarantineAction::Show { id } => {
                if let Response::QuarantineItem(item) =
                    send(&mut client, Command::QuarantineShow { id }).await?
                {
                    println!("{}", serde_json::to_string_pretty(&item)?);
                }
            }
            QuarantineAction::Restore { id, destination } => {
                if let Response::QuarantineItem(item) = send(
                    &mut client,
                    Command::QuarantineRestore {
                        id,
                        destination: destination.map(|path| path.display().to_string()),
                    },
                )
                .await?
                {
                    println!("restored {}: {}", item.id, item.action_result);
                }
            }
            QuarantineAction::Delete { id } => {
                if let Response::QuarantineItem(item) =
                    send(&mut client, Command::QuarantineDelete { id }).await?
                {
                    println!("deleted {}: {}", item.id, item.action_result);
                }
            }
        },
        Cmd::Allow { action } => match action {
            AllowAction::List => {
                if let Response::AllowRules(rules) = send(&mut client, Command::AllowList).await? {
                    print_allow_rules(&rules);
                }
            }
            AllowAction::Add {
                kind,
                value,
                parent,
                reason,
                expires_hours,
            } => {
                let expires_ms = expires_hours
                    .map(|hours| {
                        if !(1..=8_760).contains(&hours) {
                            anyhow::bail!("--expires-hours must be between 1 and 8760");
                        }
                        Ok(now_ms().saturating_add(hours.saturating_mul(3_600_000)))
                    })
                    .transpose()?;
                if let Response::AllowRule(rule) = send(
                    &mut client,
                    Command::AllowAdd {
                        kind: kind.into(),
                        value,
                        parent,
                        reason,
                        expires_ms,
                    },
                )
                .await?
                {
                    println!("added scoped allow rule {}", rule.id);
                }
            }
            AllowAction::Delete { id } => {
                send(&mut client, Command::AllowDelete { id: id.clone() }).await?;
                println!("deleted allow rule {id}");
            }
        },
        Cmd::Feedback {
            incident_id,
            verdict,
            reason,
        } => {
            if let Response::Feedback(feedback) = send(
                &mut client,
                Command::Feedback {
                    incident_id,
                    verdict: verdict.into(),
                    reason,
                },
            )
            .await?
            {
                println!(
                    "recorded {:?} feedback for incident #{}",
                    feedback.verdict, feedback.incident_id
                );
            }
        }
        Cmd::Baseline { action } => {
            let action = match action {
                BaselineActionArg::Show => BaselineAction::Show,
                BaselineActionArg::Freeze => BaselineAction::Freeze,
                BaselineActionArg::Unfreeze => BaselineAction::Unfreeze,
                BaselineActionArg::Reset => BaselineAction::Reset,
                BaselineActionArg::Rebuild => BaselineAction::Rebuild,
            };
            if let Response::Baseline(report) =
                send(&mut client, Command::Baseline { action }).await?
            {
                print_baseline(&report);
            }
        }
        Cmd::Pause { seconds } => {
            if let Response::Paused { until_ms } =
                send(&mut client, Command::PauseEnforcement { seconds }).await?
            {
                println!("autonomous enforcement paused until {until_ms}");
            }
        }
        Cmd::Resume => {
            send(&mut client, Command::ResumeEnforcement).await?;
            println!("autonomous enforcement resumed");
        }
        Cmd::Doctor { .. } => unreachable!("doctor is handled before the normal client path"),
        Cmd::Audit { limit } => {
            if let Response::Audit(records) = send(&mut client, Command::Audit { limit }).await? {
                print_audit(&records);
            }
        }
        Cmd::Export {
            format,
            output,
            limit,
            redacted,
        } => {
            let format: ExportFormat = format.into();
            if let Response::Export {
                content,
                redacted,
                ..
            } = send(
                &mut client,
                Command::Export {
                    format,
                    limit,
                    redacted,
                },
            )
            .await?
            {
                std::fs::write(&output, content)
                    .with_context(|| format!("writing export {}", output.display()))?;
                println!(
                    "wrote {} export to {}",
                    if redacted { "redacted" } else { "full" },
                    output.display()
                );
            }
        }
        Cmd::Strategy { incident_id } => {
            if let Response::Assessment(a) =
                send(&mut client, Command::Strategy { incident_id }).await?
            {
                print_assessment(&a);
            }
        }
        Cmd::Policy { action } => match action {
            PolicyAction::Get => {
                if let Response::Policy(p) = send(&mut client, Command::GetPolicy).await? {
                    println!("{}", serde_json::to_string_pretty(&p)?);
                }
            }
            PolicyAction::Set { file } => {
                let text = std::fs::read_to_string(&file)
                    .with_context(|| format!("reading policy file {}", file.display()))?;
                let policy = serde_json::from_str(&text)
                    .with_context(|| format!("parsing policy file {}", file.display()))?;
                send(&mut client, Command::SetPolicy(policy)).await?;
                println!("policy updated");
            }
            PolicyAction::History { limit } => {
                if let Response::PolicyHistory(history) =
                    send(&mut client, Command::PolicyHistory { limit }).await?
                {
                    print_policy_history(&history);
                }
            }
            PolicyAction::Rollback { version } => {
                if let Response::Policy(policy) =
                    send(&mut client, Command::RollbackPolicy { version }).await?
                {
                    println!("policy rolled back from version {version}");
                    println!("{}", serde_json::to_string_pretty(&policy)?);
                }
            }
            PolicyAction::Preview { file, limit } => {
                let text = std::fs::read_to_string(&file)
                    .with_context(|| format!("reading policy file {}", file.display()))?;
                let policy = serde_json::from_str(&text)
                    .with_context(|| format!("parsing policy file {}", file.display()))?;
                if let Response::PolicyPreview(report) = send(
                    &mut client,
                    Command::PolicyPreview { policy, limit },
                )
                .await?
                {
                    print_policy_preview(&report);
                }
            }
        },
        Cmd::Kill { pid } => {
            if let Response::Killed { pid } = send(&mut client, Command::Kill { pid }).await? {
                println!("killed pid {pid}");
            }
        }
        Cmd::Mode { set } => run_mode(&mut client, set).await?,
    }

    Ok(())
}

/// Connect to the daemon: honor an explicit `--socket` path on Unix; otherwise use the platform
/// default endpoint (Unix socket / Windows named pipe).
#[cfg(unix)]
async fn open_client(socket: Option<PathBuf>) -> Result<Client> {
    match socket {
        Some(path) => Client::connect(&path).await,
        None => Client::connect_default().await,
    }
}
#[cfg(not(unix))]
async fn open_client(_socket: Option<PathBuf>) -> Result<Client> {
    Client::connect_default().await
}

/// Send a command and fail loudly if the daemon returned a protocol-level error.
async fn send(client: &mut Client, cmd: Command) -> Result<Response> {
    let response = client.request(&cmd).await?;
    if let Response::Error(msg) = &response {
        anyhow::bail!("{msg}");
    }
    Ok(response)
}

async fn run_doctor(socket: Option<PathBuf>, json: bool) -> Result<bool> {
    let mut checks = local_doctor_checks(socket.as_deref());
    match open_client(socket).await {
        Ok(mut client) => {
            match client.request(&Command::Doctor).await {
                Ok(Response::Doctor(report)) => checks.extend(report.checks),
                Ok(Response::Error(error)) => checks.push(doctor_check(
                    "daemon_diagnostics",
                    DoctorLevel::Fail,
                    "Daemon rejected diagnostics",
                    error,
                    Some("inspect redoubtd logs and verify CLI/daemon versions match".into()),
                )),
                Ok(other) => checks.push(doctor_check(
                    "daemon_diagnostics",
                    DoctorLevel::Fail,
                    "Daemon returned an unexpected diagnostics response",
                    format!("{other:?}"),
                    Some("install matching redoubtd and redoubtctl versions".into()),
                )),
                Err(error) => checks.push(doctor_check(
                    "daemon_diagnostics",
                    DoctorLevel::Fail,
                    "Daemon diagnostics request failed",
                    error.to_string(),
                    Some("inspect the daemon log and restart the service".into()),
                )),
            }
            match client.request(&Command::Status).await {
                Ok(Response::Status(status)) => checks.push(doctor_check(
                    "version",
                    if status.agent_version == env!("CARGO_PKG_VERSION") {
                        DoctorLevel::Pass
                    } else {
                        DoctorLevel::Fail
                    },
                    if status.agent_version == env!("CARGO_PKG_VERSION") {
                        "CLI and daemon versions match"
                    } else {
                        "CLI and daemon versions differ"
                    },
                    format!(
                        "redoubtctl {}; redoubtd {}; protocol v{}",
                        env!("CARGO_PKG_VERSION"),
                        status.agent_version,
                        status.protocol_version
                    ),
                    (status.agent_version != env!("CARGO_PKG_VERSION")).then(|| {
                        "reinstall both binaries from the same release package and restart the service"
                            .into()
                    }),
                )),
                Ok(other) => checks.push(doctor_check(
                    "version",
                    DoctorLevel::Fail,
                    "Could not verify daemon version",
                    format!("unexpected response: {other:?}"),
                    Some("install matching redoubtd and redoubtctl versions".into()),
                )),
                Err(error) => checks.push(doctor_check(
                    "version",
                    DoctorLevel::Fail,
                    "Could not verify daemon version",
                    error.to_string(),
                    Some("restart the daemon and rerun doctor".into()),
                )),
            }
        }
        Err(error) => checks.push(doctor_check(
            "daemon",
            DoctorLevel::Fail,
            "Daemon is not reachable",
            error.to_string(),
            Some(service_restart_remediation()),
        )),
    }

    let report = DoctorReport {
        generated_ms: now_ms(),
        platform: std::env::consts::OS.into(),
        checks,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_doctor(&report);
    }
    Ok(report.healthy())
}

fn local_doctor_checks(socket: Option<&std::path::Path>) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let runtime = runtime_dir();
    match std::fs::symlink_metadata(&runtime) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => checks.push(
            doctor_check(
                "runtime_directory",
                DoctorLevel::Fail,
                "Runtime path is not a real directory",
                runtime.display().to_string(),
                Some("remove the unsafe path and recreate ~/.redoubt as an owner-only directory".into()),
            ),
        ),
        Ok(metadata) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = metadata.permissions().mode() & 0o777;
                checks.push(doctor_check(
                    "runtime_permissions",
                    if mode & 0o077 == 0 {
                        DoctorLevel::Pass
                    } else {
                        DoctorLevel::Fail
                    },
                    if mode & 0o077 == 0 {
                        "Runtime directory is owner-only"
                    } else {
                        "Runtime directory permissions are too broad"
                    },
                    format!("{} mode {:o}", runtime.display(), mode),
                    (mode & 0o077 != 0).then(|| format!("chmod 700 {}", runtime.display())),
                ));
            }
            #[cfg(not(unix))]
            checks.push(doctor_check(
                "runtime_directory",
                DoctorLevel::Pass,
                "Runtime directory exists",
                runtime.display().to_string(),
                None,
            ));
        }
        Err(error) => checks.push(doctor_check(
            "runtime_directory",
            DoctorLevel::Fail,
            "Runtime directory is missing",
            error.to_string(),
            Some("start redoubtd or run the platform installer".into()),
        )),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let endpoint = socket
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(default_socket_path);
        match std::fs::symlink_metadata(&endpoint) {
            Ok(metadata) => {
                let safe = metadata.file_type().is_socket()
                    && metadata.permissions().mode() & 0o077 == 0;
                checks.push(doctor_check(
                    "ipc_permissions",
                    if safe { DoctorLevel::Pass } else { DoctorLevel::Fail },
                    if safe {
                        "Local command socket is owner-only"
                    } else {
                        "Local command endpoint is not a safe owner-only socket"
                    },
                    format!(
                        "{} mode {:o}",
                        endpoint.display(),
                        metadata.permissions().mode() & 0o777
                    ),
                    (!safe).then(|| {
                        "stop redoubtd, remove the unsafe endpoint, and restart the service".into()
                    }),
                ));
            }
            Err(error) => checks.push(doctor_check(
                "ipc_permissions",
                DoctorLevel::Fail,
                "Local command socket is unavailable",
                error.to_string(),
                Some(service_restart_remediation()),
            )),
        }
    }

    let service = service_definition_path();
    if let Some(path) = service {
        checks.push(doctor_check(
            "service_definition",
            if path.is_file() {
                DoctorLevel::Pass
            } else {
                DoctorLevel::Warning
            },
            if path.is_file() {
                "Per-user service definition is installed"
            } else {
                "No per-user service definition was found"
            },
            path.display().to_string(),
            (!path.is_file()).then(|| "run the platform installer for automatic restart/login start".into()),
        ));
    }
    checks
}

fn service_definition_path() -> Option<PathBuf> {
    let home = redoubt_core::home_dir();
    #[cfg(target_os = "macos")]
    return Some(home.join("Library/LaunchAgents/com.redoubt.redoubtd.plist"));
    #[cfg(target_os = "linux")]
    return Some(home.join(".config/systemd/user/redoubtd.service"));
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    None
}

fn service_restart_remediation() -> String {
    if cfg!(target_os = "macos") {
        "run `launchctl kickstart -k gui/$(id -u)/com.redoubt.redoubtd` or rerun dist/install.sh"
            .into()
    } else if cfg!(target_os = "linux") {
        "run `systemctl --user restart redoubtd` or rerun dist/linux/install.sh".into()
    } else {
        "start the Redoubt Scheduled Task or rerun dist/windows/install.ps1".into()
    }
}

fn doctor_check(
    id: impl Into<String>,
    level: DoctorLevel,
    summary: impl Into<String>,
    detail: impl Into<String>,
    remediation: Option<String>,
) -> DoctorCheck {
    DoctorCheck {
        id: id.into(),
        level,
        summary: summary.into(),
        detail: detail.into(),
        remediation,
    }
}

fn print_doctor(report: &DoctorReport) {
    println!("Redoubt doctor ({})", report.platform);
    for check in &report.checks {
        let marker = match check.level {
            DoctorLevel::Pass => "PASS",
            DoctorLevel::Warning => "WARN",
            DoctorLevel::Fail => "FAIL",
        };
        println!("[{marker}] {} — {}", check.id, check.summary);
        println!("       {}", check.detail);
        if let Some(remediation) = &check.remediation {
            println!("       fix: {remediation}");
        }
    }
    let failures = report
        .checks
        .iter()
        .filter(|check| check.level == DoctorLevel::Fail)
        .count();
    let warnings = report
        .checks
        .iter()
        .filter(|check| check.level == DoctorLevel::Warning)
        .count();
    println!(
        "\nResult: {} ({} failure(s), {} warning(s))",
        if failures == 0 { "healthy" } else { "needs attention" },
        failures,
        warnings
    );
}

fn print_status(s: &StatusReport) {
    println!("Redoubt daemon");
    println!("  agent version   {}", s.agent_version);
    println!("  protocol        v{}", s.protocol_version);
    println!("  sensor          {}", s.sensor);
    println!(
        "  model           {}",
        s.model_id.as_deref().unwrap_or("(none — rules+heuristic)")
    );
    let mode_note = if s.enforcement == "enforce" {
        "enforce (autonomous kill)".to_string()
    } else if s.enforcement.starts_with("paused_until_") {
        format!(
            "paused until {} (monitoring continues)",
            s.enforcement.trim_start_matches("paused_until_")
        )
    } else {
        "monitor (advisory only)".to_string()
    };
    println!("  mode            {mode_note}");
    println!("  uptime          {}", human_duration(s.uptime_ms));
    println!("  events seen     {}", s.events_seen);
    println!("  decisions made  {}", s.decisions_made);
    println!("  denies          {}", s.denies);
    println!("  escalations     {}", s.escalations);
    println!("  MITRE alerts    {}", s.alerts_raised);
    println!("  incidents       {}", s.incidents);
    println!("  auto-kills      {}", s.auto_kills);
    println!(
        "  brain learned   {} launches (confidence {:.0}%)",
        s.baseline_total_launches,
        s.baseline_confidence * 100.0
    );
}

/// Print or change the enforcement mode. Setting it does a get-mutate-set on the whole policy so
/// the daemon needs no dedicated command — the same `SetPolicy` the cloud console will use.
async fn run_mode(client: &mut Client, set: Option<String>) -> Result<()> {
    let Response::Policy(mut policy) = send(client, Command::GetPolicy).await? else {
        anyhow::bail!("unexpected reply to get-policy");
    };
    match set {
        None => {
            println!("{}", mode_str(&policy.enforcement));
        }
        Some(m) => {
            policy.enforcement = match m.as_str() {
                "enforce" => EnforcementMode::Enforce,
                _ => EnforcementMode::Monitor,
            };
            send(client, Command::SetPolicy(policy.clone())).await?;
            println!("enforcement mode → {}", mode_str(&policy.enforcement));
            if policy.enforcement == EnforcementMode::Enforce {
                println!("⚠ Redoubt will now autonomously kill processes it denies with high confidence.");
            }
        }
    }
    Ok(())
}

fn mode_str(m: &EnforcementMode) -> &'static str {
    match m {
        EnforcementMode::Monitor => "monitor",
        EnforcementMode::Enforce => "enforce",
    }
}

fn print_decisions(decisions: &[Decision]) {
    if decisions.is_empty() {
        println!("(no decisions yet — trigger some activity and try again)");
        return;
    }
    for d in decisions {
        let verdict = match d.verdict {
            Verdict::Deny => "DENY ",
            Verdict::Allow if d.escalate => "ESCAL",
            Verdict::Allow => "allow",
        };
        let pid = d.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        println!(
            "[{}] score {:.2} conf {:.0}%  pid {}",
            verdict,
            d.score,
            d.confidence * 100.0,
            pid
        );
        for reason in &d.reasons {
            println!("        · {reason}");
        }
    }
}

fn print_alerts(alerts: &[Alert]) {
    if alerts.is_empty() {
        println!("(no alerts yet — trigger some activity and try again)");
        return;
    }
    for a in alerts {
        let sev = match a.severity {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED ",
            Severity::Low => "LOW ",
            Severity::Info => "INFO",
        };
        let mitre = a.mitre.as_deref().unwrap_or("-");
        let pid = a.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        println!("[{sev}] {mitre:<10} {}  (pid {pid})", a.title);
        println!("        · {}", a.detail);
    }
}

fn print_incidents(incidents: &[Incident]) {
    if incidents.is_empty() {
        println!("(no incidents yet — correlated behaviour will appear here)");
        return;
    }
    for i in incidents {
        print_incident(i);
    }
}

fn print_incident(i: &Incident) {
        let status = incident_status(i.status);
        let pid = i.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        println!(
            "#{} [{}] score {:.2}  {} alerts  pid {}",
            i.id, status, i.score, i.alert_count, pid
        );
        println!("     techniques: {}", i.techniques.join(", "));
        println!("     {}", i.rationale);
        for action in &i.actions {
            println!("     ✔ {action}");
        }
}

fn incident_status(status: IncidentStatus) -> &'static str {
    match status {
        IncidentStatus::Open => "OPEN",
        IncidentStatus::Contained => "CONTAINED",
        IncidentStatus::Acknowledged => "ACKNOWLEDGED",
        IncidentStatus::Dismissed => "DISMISSED",
    }
}

fn print_quarantine(items: &[QuarantineRecord]) {
    if items.is_empty() {
        println!("(quarantine is empty)");
        return;
    }
    for item in items {
        println!(
            "{} [{:?}] {}",
            item.id, item.state, item.original_path
        );
        println!("     sha256 {}", item.sha256);
        println!("     {}", item.action_result);
    }
}

fn print_allow_rules(rules: &[AllowRule]) {
    if rules.is_empty() {
        println!("(no active allow rules)");
        return;
    }
    for rule in rules {
        let expiry = rule
            .expires_ms
            .map(|value| value.to_string())
            .unwrap_or_else(|| "never".into());
        println!(
            "{} [{:?}] {}  expires={}",
            rule.id, rule.kind, rule.value, expiry
        );
        if let Some(parent) = &rule.parent {
            println!("     parent {parent}");
        }
        println!("     {} ({})", rule.reason, rule.actor);
    }
}

fn print_baseline(report: &BaselineReport) {
    println!("Adaptive baseline");
    println!("  launches   {}", report.total_launches);
    println!("  paths      {}", report.unique_paths);
    println!("  confidence {:.0}%", report.confidence * 100.0);
    println!("  learning   {}", if report.frozen { "frozen" } else { "active" });
}

fn print_policy_preview(report: &PolicyPreviewReport) {
    println!("Policy dry run");
    println!("  events evaluated {}", report.evaluated_events);
    println!("  current denies   {}", report.current_denies);
    println!("  proposed denies  {}", report.proposed_denies);
    println!("  newly denied     {}", report.newly_denied);
    println!("  newly allowed    {}", report.newly_allowed);
}

fn print_audit(records: &[AuditRecord]) {
    if records.is_empty() {
        println!("(no controller audit records yet)");
        return;
    }
    for record in records {
        let outcome = if record.success { "OK" } else { "DENIED" };
        println!(
            "{} [{}] {} {} via {} ({})",
            record.ts_ms, outcome, record.actor, record.action, record.origin, record.request_id
        );
        println!("        · {}", record.result);
    }
}

fn print_policy_history(history: &[PolicyVersion]) {
    if history.is_empty() {
        println!("(no policy history)");
        return;
    }
    for version in history {
        let active = if version.active { " active" } else { "" };
        println!(
            "v{}{}  activated={}  actor={}  mode={}",
            version.version,
            active,
            version.activated_ms,
            version.actor,
            mode_str(&version.policy.enforcement)
        );
    }
}

fn print_assessment(a: &StrategicAssessment) {
    let prio = match a.priority {
        Priority::P1 => "P1 — act now",
        Priority::P2 => "P2 — investigate promptly",
        Priority::P3 => "P3 — review when able",
        Priority::P4 => "P4 — informational",
    };
    println!("Strategist assessment — incident #{}", a.incident_id);
    println!("  priority       {prio}");
    println!("  attack pattern {}", a.attack_pattern);
    println!("  kill chain     {}", a.killchain_stage);
    println!("  objective      {}", a.objective);
    println!("  confidence     {:.0}%", a.confidence * 100.0);
    println!("\n  {}\n", a.narrative);
    println!("  Recommended actions:");
    for r in &a.recommended_actions {
        println!("    → {r}");
    }
    if !a.proposed_rules.is_empty() {
        println!("  Proposed detections:");
        for r in &a.proposed_rules {
            println!("    + {r}");
        }
    }
}

/// Render a millisecond span as a compact `1h2m3s` string.
fn human_duration(ms: u64) -> String {
    let secs = ms / 1000;
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h{m}m{s}s")
    } else if m > 0 {
        format!("{m}m{s}s")
    } else {
        format!("{s}s")
    }
}
