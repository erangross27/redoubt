//! `redoubtctl` — the local controller for `redoubtd`.
//!
//! It is a thin mouth over [`redoubt_ipc`]: every subcommand becomes exactly one [`Command`],
//! and the reply is formatted for a human. The point worth noticing is that this binary contains
//! *no* Redoubt logic — it only speaks the protocol. When the cloud console arrives it will send
//! these same commands over a different transport, which is the whole design.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use redoubt_core::{
    Alert, Decision, EnforcementMode, Incident, IncidentStatus, Priority, Severity,
    StrategicAssessment, Verdict,
};
use redoubt_ipc::{Client, Command, Response, StatusReport};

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
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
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
        "enforce (autonomous kill)"
    } else {
        "monitor (advisory only)"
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
        let status = match i.status {
            IncidentStatus::Open => "OPEN",
            IncidentStatus::Contained => "CONTAINED",
            IncidentStatus::Dismissed => "DISMISSED",
        };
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
