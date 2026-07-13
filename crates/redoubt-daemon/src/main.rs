//! `redoubtd` — the Redoubt daemon.
//!
//! Wiring only: it starts the Phase-0 sensor, streams every observation through the Decision
//! Brain, keeps a ring of recent decisions, and serves the command socket. The interesting
//! judgement all lives in `redoubt-brain`; this binary is the body around that brain.

mod state;

use std::sync::Arc;

use std::time::Duration;

use anyhow::{Context, Result};
use redoubt_brain::{Brain, HostBaseline, LinearModel};
use redoubt_core::{
    now_ms, Alert, AuditRecord, Decision, EnforcementMode, Event, EventKind, Incident, Policy,
    QuarantineRecord, QuarantineState, Verdict,
};
use redoubt_selfdefense::{RansomwareCanary, SelfDefense};
use redoubt_hunt::{BeaconScan, PersistenceSweep};
use redoubt_detect::DetectionEngine;
use redoubt_ipc::{
    read_msg, runtime_dir, write_msg, AcceptedConnection, BaselineAction, Command, CommandRequest,
    Listener, Response,
};
use redoubt_respond::{AutoResponse, KillOutcome};
use redoubt_store::{RetentionPolicy, Store};
use tokio::io::BufReader;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::state::DaemonState;

/// Persist the learned baseline every this-many observations.
const SAVE_EVERY: u64 = 25;

/// How often the self-defense heartbeat re-verifies Redoubt's own critical files.
const SELF_CHECK_SECS: u64 = 15;

/// How often the proactive hunts (dormant persistence + outbound beacons) re-sweep the host.
const HUNT_INTERVAL_SECS: u64 = 600;

/// Resolve once a SIGTERM arrives (how `launchctl` stops a service). On a platform without unix
/// signals this future never completes, which is fine — Ctrl-C still drives shutdown.
async fn wait_sigterm() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                term.recv().await;
            }
            Err(e) => {
                warn!(error = %e, "could not install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await;
    }
}

type Shared = Arc<Mutex<DaemonState>>;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    let runtime = runtime_dir();
    std::fs::create_dir_all(&runtime)?;
    let baseline_path = runtime.join("baseline.json");
    let model_path = runtime.join("model.json");
    let retention = retention_from_env()?;
    let mut store = Store::open(runtime.join("state.db"), retention)?;
    store.integrity_check()?;

    // The brain starts from whatever it learned on previous runs, so it keeps getting smarter
    // about this host across restarts.
    let mut policy = match store.load_active_policy()? {
        Some(policy) => {
            info!("loaded active policy from durable state");
            policy
        }
        None => {
            let policy = Policy::default();
            store.activate_policy(&policy, "system:first-run")?;
            policy
        }
    };
    // The LaunchAgent (or the user) can start us straight in enforce mode via the environment, so
    // autonomous response survives a login/restart without a persisted policy. Absent/false → the
    // safe monitor default. A running daemon can still be flipped live with `redoubtctl mode`.
    if env_is_truthy("REDOUBT_ENFORCE") {
        policy.enforcement = redoubt_core::EnforcementMode::Enforce;
        store.activate_policy(&policy, "environment:REDOUBT_ENFORCE")?;
        warn!("starting in ENFORCE mode (REDOUBT_ENFORCE set) — will autonomously kill on confident denies");
    }
    let baseline = HostBaseline::load_checked(&baseline_path)
        .with_context(|| format!("loading learned baseline {}", baseline_path.display()))?;
    info!(
        learned_launches = baseline.total_launches,
        "loaded host baseline"
    );

    // The star: prefer a site-provided model dropped next to the baseline; otherwise use the model
    // baked into this binary at build time (the one that ships in the installer).
    let model = match LinearModel::load(&model_path) {
        Some(m) => {
            info!(model = %m.id, source = "override", path = %model_path.display(), "loaded model");
            m
        }
        None => {
            let m = LinearModel::embedded();
            info!(model = %m.id, source = "embedded", "loaded model");
            m
        }
    };
    // Active deception: plant honeytokens BEFORE the sensor starts watching (so our own creation
    // writes are not mistaken for tampering), and add their directories to the watch set. Beyond the
    // controlled decoy dir, drop non-colliding bait into the *real* credential locations an
    // autonomous attacker enumerates first (~/.aws, ~/.ssh, …) — only where they already exist, and
    // never overwriting a real file — so bait sits among genuine loot.
    let mut deception = redoubt_deception::Deception::plant(&runtime.join("decoys")).ok();
    if let Some(d) = deception.as_mut() {
        if let Ok(home) = std::env::var("HOME") {
            d.bait_real_credential_paths(std::path::Path::new(&home));
        }
        for dir in d.watch_dirs() {
            if !policy.watch_dirs.contains(&dir) {
                policy.watch_dirs.push(dir);
            }
        }
        info!(decoys = d.tokens().len(), "honeytokens armed");
    }
    let deception = Arc::new(deception);

    // Protect the protector: fingerprint our own binary + LaunchAgent so we notice an attacker
    // trying to disable us, and detect a force-kill restart via the run sentinel.
    let selfdef = Arc::new(SelfDefense::arm(&runtime));
    let boot_alert = selfdef.check_unclean_restart(now_ms());
    if let Err(e) = selfdef.mark_running(std::process::id()) {
        warn!(error = %e, "could not write self-defense sentinel");
    }

    let brain = Brain::new(policy.clone(), baseline).with_model(model);
    let state: Shared = Arc::new(Mutex::new(DaemonState::new(brain, baseline_path, store)?));

    // If the previous instance vanished without a clean shutdown, surface it now.
    if let Some(alert) = boot_alert {
        warn!(rule = %alert.rule_id, "SELF-DEFENSE: {}", alert.detail);
        state.lock().await.record_alerts(vec![alert]);
    }

    // Detection engine: enriches events (real code-signature verdicts) and raises MITRE alerts.
    let detector = Arc::new(DetectionEngine::new());
    info!("detection engine ready (codesign enrichment + MITRE rules)");

    // Sensor → detect → brain event loop.
    let self_pid = std::process::id() as i32;
    let mut events = redoubt_sensor_poll::spawn(&policy)?;
    info!(enforcement = ?policy.enforcement, "poll sensor started (process + file watch)");
    let ev_state = state.clone();
    let ev_detector = detector.clone();
    let ev_deception = deception.clone();
    let mut canary = RansomwareCanary::new();
    tokio::spawn(async move {
        while let Some(mut event) = events.recv().await {
            // Enrich first (fills real signature status), so both the alerts and the brain's
            // decision are computed on the truth of the binary's provenance.
            ev_detector.enrich(&mut event);
            let mut st = ev_state.lock().await;
            let mut alerts = ev_detector.detect(&event, &st.policy());
            // Deception: any touch of a planted honeytoken is a critical, high-confidence signal.
            if let Some(d) = ev_deception.as_ref() {
                if let Some(hit) = d.inspect(&event) {
                    warn!(rule = %hit.rule_id, detail = %hit.detail, "HONEYTOKEN TRIPPED");
                    alerts.push(hit);
                }
            }
            // Ransomware canary: a burst of file modifications is mass-encryption in progress.
            if let EventKind::FileModified { path } | EventKind::FileCreated { path } = &event.kind {
                if let Some(hit) = canary.observe(path, event.ts_ms) {
                    warn!(rule = %hit.rule_id, detail = %hit.detail, "RANSOMWARE CANARY");
                    alerts.push(hit);
                }
            }
            let decision = st.assess(&event, &mut alerts);
            log_alerts(&alerts);
            log_decision(&event, &decision);
            // Fold this event's alerts + decision into the correlated incident story, and run the
            // response playbook if the incident just crossed the action threshold.
            if let Some(ingest) = st.correlate(&event, &alerts, &decision) {
                if ingest.trigger_playbook {
                    run_playbook(&mut st, &event, &ingest.incident, self_pid);
                }
            }
            st.record_alerts(alerts);
            // The brain also acts on a single confident verdict — fast kill, guardrailed, no entitlement.
            autonomous_response(&mut st, &event, &decision, self_pid);
            st.maybe_save(SAVE_EVERY);
        }
        warn!("sensor stream ended");
    });

    // Self-defense heartbeat: periodically re-verify our own binary/LaunchAgent haven't been
    // tampered with. A change or deletion is an attempt to blind Redoubt → a Critical alert.
    let sd_check = selfdef.clone();
    let sd_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(SELF_CHECK_SECS));
        tick.tick().await; // the first tick fires immediately; skip it (we just armed)
        loop {
            tick.tick().await;
            let alerts = sd_check.check(now_ms());
            if !alerts.is_empty() {
                for a in &alerts {
                    warn!(rule = %a.rule_id, "SELF-DEFENSE: {}", a.detail);
                }
                sd_state.lock().await.record_alerts(alerts);
            }
        }
    });

    // Proactive hunts: sweep the persistence surfaces and outbound connections at startup and on a
    // slow timer. These catch a foothold established *before* Redoubt was installed (a LaunchAgent
    // re-running a payload, a beacon already phoning home) — dormant state the live event stream
    // never observes because nothing new launches. Blocking work (filesystem + `lsof`) runs off the
    // async runtime.
    let hunt_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(HUNT_INTERVAL_SECS));
        loop {
            tick.tick().await; // fires immediately → an initial sweep the moment we start
            let alerts = tokio::task::spawn_blocking(|| {
                let mut a = PersistenceSweep::for_this_host().scan(now_ms());
                a.extend(BeaconScan::new().scan(now_ms()));
                a
            })
            .await
            .unwrap_or_default();
            if !alerts.is_empty() {
                for a in &alerts {
                    warn!(
                        rule = %a.rule_id,
                        mitre = a.mitre.as_deref().unwrap_or("-"),
                        severity = ?a.severity,
                        "HUNT: {}",
                        a.detail
                    );
                }
                hunt_state.lock().await.record_alerts(alerts);
            }
        }
    });

    // Optional outbound cloud control plane. When REDOUBT_CLOUD_ENDPOINT is set, dial out and let
    // the cloud drive the *same* command dispatch the local socket uses — the web console becomes a
    // second controller with no new engine code. The endpoint never listens inbound.
    if let Ok(endpoint) = std::env::var("REDOUBT_CLOUD_ENDPOINT") {
        let mut cfg = redoubt_cloud::CloudConfig::new(endpoint.clone(), &runtime);
        if let Some(path) = env_path("REDOUBT_CLOUD_CLIENT_CERT") {
            cfg.client_certificate_path = path;
        }
        if let Some(path) = env_path("REDOUBT_CLOUD_CLIENT_KEY") {
            cfg.client_private_key_path = path;
        }
        cfg.ca_certificate_path = env_path("REDOUBT_CLOUD_CA_CERT");
        cfg.server_name = std::env::var("REDOUBT_CLOUD_SERVER_NAME").ok();
        let cloud_state = state.clone();
        let handler = move |request: CommandRequest| {
            let state = cloud_state.clone();
            async move { dispatch(request, &state).await }
        };
        info!(endpoint = %endpoint, "mTLS cloud connector configured (outbound control plane)");
        tokio::spawn(redoubt_cloud::connect_and_serve(cfg, handler));
    }

    // Command endpoint — a Unix domain socket on Unix, a Windows named pipe on Windows; the same
    // newline-JSON protocol travels over either, and neither listens on a network interface.
    info!(endpoint = %redoubt_ipc::default_socket_path().display(), "binding local command endpoint");
    let listener = Listener::bind_default().await?;
    info!("redoubtd listening for commands");

    tokio::select! {
        result = accept_loop(listener, state.clone()) => {
            if let Err(e) = result {
                error!(error = %e, "accept loop terminated");
            }
        }
        _ = tokio::signal::ctrl_c() => {
            info!("shutdown signal received (Ctrl-C)");
        }
        _ = wait_sigterm() => {
            info!("shutdown signal received (SIGTERM)");
        }
    }

    // Clean shutdown: clear the self-defense sentinel so this graceful stop (a SIGTERM from
    // launchctl, or Ctrl-C) is not later mistaken for a force-kill. Only an uncatchable SIGKILL —
    // the tool of an attacker disabling us — now leaves the sentinel behind.
    selfdef.mark_clean_shutdown();
    // Persist everything the brain learned before we go. (The command endpoint is cleaned up by the
    // next start's bind — we can't rely on Drop here because we exit the process directly below.)
    state.lock().await.save();
    info!("redoubtd stopped");
    // Everything persistent is flushed and the run sentinel cleared, so this is a *clean* stop.
    // Exit promptly rather than returning: the FSEvents file-watcher lives in a blocking task parked
    // on its OS event channel and never wakes, so letting the tokio runtime drop would block
    // teardown on it — and a service manager (launchd/systemd) SIGTERM must yield a fast exit or it
    // escalates to SIGKILL (which our own self-defense would then read as a force-kill).
    std::process::exit(0);
}

fn env_path(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
}

fn retention_from_env() -> Result<RetentionPolicy> {
    let defaults = RetentionPolicy::default();
    let max_age_days = env_u64("REDOUBT_RETENTION_DAYS")?.unwrap_or(defaults.max_age_days);
    let max_records_per_table = env_u64("REDOUBT_RETENTION_MAX_RECORDS")?
        .unwrap_or(defaults.max_records_per_table);
    let max_database_bytes = env_u64("REDOUBT_RETENTION_MAX_DB_MB")?
        .map(|megabytes| megabytes.saturating_mul(1024 * 1024))
        .unwrap_or(defaults.max_database_bytes);
    RetentionPolicy {
        max_age_days,
        max_records_per_table,
        max_database_bytes,
    }
    .validate()
}

fn env_u64(name: &str) -> Result<Option<u64>> {
    std::env::var(name)
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .with_context(|| format!("{name} must be a positive integer"))
        })
        .transpose()
}

/// Accept controller connections forever, one task per connection.
async fn accept_loop(mut listener: Listener, state: Shared) -> Result<()> {
    loop {
        let connection = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(connection, state).await {
                warn!(error = %e, "connection error");
            }
        });
    }
}

/// Serve one controller connection: read commands, dispatch, reply, until the peer disconnects.
async fn handle_conn(connection: AcceptedConnection, state: Shared) -> Result<()> {
    let actor = match connection.peer.pid {
        Some(pid) => format!("{}:pid:{pid}", connection.peer.actor),
        None => connection.peer.actor,
    };
    let mut io = BufReader::new(connection.stream);
    while let Some(cmd) = read_msg::<_, Command>(&mut io).await? {
        let response = dispatch(CommandRequest::local(actor.clone(), cmd), &state).await;
        write_msg(&mut io, &response).await?;
    }
    Ok(())
}

/// Map one command to its response. This is the whole control surface — the same surface the
/// cloud connector will drive in Phase 4.
async fn dispatch(request: CommandRequest, state: &Shared) -> Response {
    let context = request.context.clone();
    let action = request.command.audit_name().to_string();
    let context_check = state
        .lock()
        .await
        .validate_request_context(&request.context);
    let response = if let Err(e) = context_check {
        Response::Error(e)
    } else if let Err(e) = request.authorize() {
        Response::Error(e.to_string())
    } else {
        dispatch_authorized(request.command, &context.actor, state).await
    };
    let success = !matches!(response, Response::Error(_));
    let result = response_audit_summary(&response);
    state.lock().await.record_audit(AuditRecord {
        ts_ms: now_ms(),
        request_id: context.request_id,
        actor: context.actor,
        role: format!("{:?}", context.role).to_lowercase(),
        origin: format!("{:?}", context.origin).to_lowercase(),
        action,
        success,
        result,
    });
    response
}

async fn dispatch_authorized(cmd: Command, actor: &str, state: &Shared) -> Response {
    match cmd {
        Command::Status => Response::Status(state.lock().await.status()),
        Command::GetPolicy => Response::Policy(state.lock().await.policy()),
        Command::PolicyHistory { limit } => match state.lock().await.policy_history(limit) {
            Ok(history) => Response::PolicyHistory(history),
            Err(e) => Response::Error(format!("could not load policy history: {e}")),
        },
        Command::RollbackPolicy { version } => {
            match state.lock().await.rollback_policy(version, actor) {
                Ok(policy) => Response::Policy(policy),
                Err(e) => Response::Error(format!("could not roll back policy: {e}")),
            }
        }
        Command::SetPolicy(policy) => {
            match policy.validate() {
                Ok(()) => {
                    match state.lock().await.set_policy(policy, actor) {
                        Ok(version) => {
                            info!(version, actor, "policy updated via command");
                            Response::Ok
                        }
                        Err(e) => Response::Error(format!("could not persist policy: {e}")),
                    }
                }
                Err(e) => Response::Error(format!("invalid policy: {e}")),
            }
        }
        Command::Decisions { limit } => Response::Decisions(state.lock().await.recent(limit)),
        Command::Alerts { limit } => Response::Alerts(state.lock().await.recent_alerts(limit)),
        Command::Incidents { limit } => {
            Response::Incidents(state.lock().await.recent_incidents(limit))
        }
        Command::Incident { incident_id } => match state.lock().await.incident(incident_id) {
            Some(incident) => Response::Incident(incident),
            None => Response::Error(format!("no incident with id {incident_id}")),
        },
        Command::IncidentUpdate {
            incident_id,
            status,
            reason,
        } => {
            let result = if status == redoubt_core::IncidentStatus::Contained {
                state
                    .lock()
                    .await
                    .contain_incident(incident_id, &reason)
            } else {
                state
                    .lock()
                    .await
                    .set_incident_status(incident_id, status, &reason)
            };
            match result {
                Ok(incident) => Response::Incident(incident),
                Err(error) => Response::Error(format!("could not update incident: {error}")),
            }
        }
        Command::Feedback {
            incident_id,
            verdict,
            reason,
        } => match state
            .lock()
            .await
            .record_feedback(incident_id, verdict, &reason, actor)
        {
            Ok(feedback) => Response::Feedback(feedback),
            Err(error) => Response::Error(format!("could not record feedback: {error}")),
        },
        Command::QuarantineList {
            include_resolved,
            limit,
        } => match state
            .lock()
            .await
            .quarantine_list(include_resolved, limit)
        {
            Ok(items) => Response::Quarantine(items),
            Err(error) => Response::Error(format!("could not list quarantine: {error}")),
        },
        Command::QuarantineShow { id } => match state.lock().await.quarantine(&id) {
            Ok(Some(item)) => Response::QuarantineItem(item),
            Ok(None) => Response::Error(format!("no quarantine item with id {id}")),
            Err(error) => Response::Error(format!("could not read quarantine: {error}")),
        },
        Command::QuarantineRestore { id, destination } => match state
            .lock()
            .await
            .restore_quarantine(&id, destination.as_deref().map(std::path::Path::new))
        {
            Ok(item) => Response::QuarantineItem(item),
            Err(error) => Response::Error(format!("could not restore quarantine: {error}")),
        },
        Command::QuarantineDelete { id } => match state.lock().await.delete_quarantine(&id) {
            Ok(item) => Response::QuarantineItem(item),
            Err(error) => Response::Error(format!("could not delete quarantine: {error}")),
        },
        Command::AllowList => Response::AllowRules(state.lock().await.allow_rules()),
        Command::AllowAdd {
            kind,
            value,
            parent,
            reason,
            expires_ms,
        } => match state.lock().await.add_allow_rule(
            kind,
            value,
            parent,
            reason,
            actor.to_string(),
            expires_ms,
        ) {
            Ok(rule) => Response::AllowRule(rule),
            Err(error) => Response::Error(format!("could not add allow rule: {error}")),
        },
        Command::AllowDelete { id } => match state.lock().await.delete_allow_rule(&id) {
            Ok(true) => Response::Ok,
            Ok(false) => Response::Error(format!("no allow rule with id {id}")),
            Err(error) => Response::Error(format!("could not delete allow rule: {error}")),
        },
        Command::Baseline { action } => {
            let result = match action {
                BaselineAction::Show => Ok(state.lock().await.baseline_report()),
                BaselineAction::Freeze => state.lock().await.freeze_baseline(true),
                BaselineAction::Unfreeze => state.lock().await.freeze_baseline(false),
                BaselineAction::Reset => state.lock().await.reset_baseline(),
                BaselineAction::Rebuild => state.lock().await.rebuild_baseline(),
            };
            match result {
                Ok(report) => Response::Baseline(report),
                Err(error) => Response::Error(format!("could not update baseline: {error}")),
            }
        }
        Command::PauseEnforcement { seconds } => {
            match state.lock().await.pause_enforcement(seconds) {
                Ok(until_ms) => Response::Paused { until_ms },
                Err(error) => Response::Error(format!("could not pause enforcement: {error}")),
            }
        }
        Command::ResumeEnforcement => match state.lock().await.resume_enforcement() {
            Ok(()) => Response::Ok,
            Err(error) => Response::Error(format!("could not resume enforcement: {error}")),
        },
        Command::PolicyPreview { policy, limit } => {
            match state.lock().await.preview_policy(policy, limit) {
                Ok(report) => Response::PolicyPreview(report),
                Err(error) => Response::Error(format!("could not preview policy: {error}")),
            }
        }
        Command::Doctor => Response::Doctor(state.lock().await.doctor_report()),
        Command::Audit { limit } => Response::Audit(state.lock().await.recent_audit(limit)),
        Command::Export {
            format,
            limit,
            redacted,
        } => match state
            .lock()
            .await
            .export_evidence(format, limit, redacted)
        {
            Ok((content, redacted)) => Response::Export {
                format,
                redacted,
                content,
            },
            Err(e) => Response::Error(format!("could not export evidence: {e}")),
        },
        Command::Strategy { incident_id } => match state.lock().await.assess_incident(incident_id) {
            Some(assessment) => Response::Assessment(assessment),
            None => Response::Error(format!("no incident with id {incident_id}")),
        },
        Command::Kill { pid } => {
            let policy = state.lock().await.policy();
            match redoubt_respond::guarded_manual_kill(
                pid,
                &policy,
                i32::try_from(std::process::id()).unwrap_or(i32::MAX),
            ) {
            Ok((target, KillOutcome::Signalled)) => {
                let detail = format!(
                    "killed {} ({})",
                    target.name,
                    target.executable.as_deref().unwrap_or("unknown executable")
                );
                state
                    .lock()
                    .await
                    .record_response_action(None, "manual_kill", true, &detail);
                info!(pid, process = %target.name, executable = ?target.executable, "guarded kill command executed");
                Response::Killed { pid }
            }
            Ok((_target, KillOutcome::AlreadyGone)) => {
                state.lock().await.record_response_action(
                    None,
                    "manual_kill",
                    false,
                    &format!("pid {pid} was not running"),
                );
                Response::Error(format!("pid {pid} was not running"))
            }
            Err(e) => {
                state.lock().await.record_response_action(
                    None,
                    "manual_kill",
                    false,
                    &e.to_string(),
                );
                Response::Error(e.to_string())
            }
            }
        },
    }
}

fn response_audit_summary(response: &Response) -> String {
    match response {
        Response::Error(message) => format!("error: {}", truncate_audit(message)),
        Response::Killed { pid } => format!("killed pid {pid}"),
        Response::Ok => "ok".into(),
        Response::Status(_) => "returned status".into(),
        Response::Policy(_) => "returned policy".into(),
        Response::PolicyHistory(items) => format!("returned {} policy versions", items.len()),
        Response::Decisions(items) => format!("returned {} decisions", items.len()),
        Response::Alerts(items) => format!("returned {} alerts", items.len()),
        Response::Incidents(items) => format!("returned {} incidents", items.len()),
        Response::Incident(incident) => format!("returned incident {}", incident.id),
        Response::Feedback(feedback) => {
            format!("recorded feedback {} for incident {}", feedback.id, feedback.incident_id)
        }
        Response::Quarantine(items) => format!("returned {} quarantine items", items.len()),
        Response::QuarantineItem(item) => {
            format!("returned quarantine item {} ({:?})", item.id, item.state)
        }
        Response::AllowRules(items) => format!("returned {} allow rules", items.len()),
        Response::AllowRule(rule) => format!("returned allow rule {}", rule.id),
        Response::Baseline(report) => format!(
            "returned baseline ({} launches, frozen={})",
            report.total_launches, report.frozen
        ),
        Response::Paused { until_ms } => format!("enforcement paused until {until_ms}"),
        Response::PolicyPreview(report) => format!(
            "previewed {} events (newly denied={}, newly allowed={})",
            report.evaluated_events, report.newly_denied, report.newly_allowed
        ),
        Response::Doctor(report) => format!(
            "returned {} doctor checks (healthy={})",
            report.checks.len(),
            report.healthy()
        ),
        Response::Audit(items) => format!("returned {} audit records", items.len()),
        Response::Export {
            format,
            redacted,
            content,
        } => format!(
            "returned {:?} export ({} bytes, redacted={redacted})",
            format,
            content.len()
        ),
        Response::Assessment(assessment) => {
            format!("returned assessment for incident {}", assessment.incident_id)
        }
    }
}

fn truncate_audit(value: &str) -> String {
    value.chars().take(512).collect()
}

/// Act on a verdict if — and only if — the guardrails permit. In `Monitor` mode this is a no-op;
/// in `Enforce` mode a confident `Deny` on an eligible process is terminated on the spot, and the
/// action (or the reason it was skipped) is logged. This is the brain *acting*, on-device.
fn autonomous_response(st: &mut DaemonState, event: &Event, decision: &Decision, self_pid: i32) {
    let policy = st.effective_policy();
    match redoubt_respond::evaluate_auto_response(decision, event, &policy, self_pid) {
        AutoResponse::Kill { pid, reason } => match redoubt_respond::kill_process(pid) {
            Ok(KillOutcome::Signalled) => {
                st.record_auto_kill();
                st.record_response_action(None, "auto_kill", true, &reason);
                warn!(pid, %reason, "AUTONOMOUS KILL — brain terminated a denied process");
            }
            Ok(KillOutcome::AlreadyGone) => {
                st.record_response_action(
                    None,
                    "auto_kill",
                    true,
                    &format!("pid {pid} already exited"),
                );
                debug!(pid, "auto-response target already exited");
            }
            Err(e) => {
                st.record_response_action(None, "auto_kill", false, &e.to_string());
                warn!(pid, error = %e, "auto-response kill failed");
            }
        },
        // Only note skips for denials, so the log isn't noisy about the benign majority.
        AutoResponse::Skip { why } if decision.verdict == Verdict::Deny => {
            st.record_response_action(None, "auto_kill_skipped", false, &why);
            debug!(%why, pid = ?decision.pid, "auto-response held back on a deny");
        }
        AutoResponse::Skip { .. } => {}
    }
}

/// Run the response playbook for an incident that just crossed the action threshold: kill the
/// offending process and quarantine its executable — guardrailed, and only in `Enforce` mode. In
/// `Monitor` mode it logs the incident and the response it *would* take, but touches nothing.
fn run_playbook(st: &mut DaemonState, event: &Event, incident: &Incident, self_pid: i32) {
    let policy = st.effective_policy();
    if policy.enforcement != EnforcementMode::Enforce {
        warn!(
            incident = incident.id,
            score = incident.score,
            techniques = ?incident.techniques,
            "INCIDENT crossed threshold — playbook WOULD run (monitor mode, no action): {}",
            incident.rationale
        );
        return;
    }

    let mut actions: Vec<String> = Vec::new();

    // 1) Terminate the process, if we have a pid that passes the kill guardrails.
    if let Some(pid) = incident.pid {
        match redoubt_respond::guarded_manual_kill(pid, &policy, self_pid) {
            Ok((_target, KillOutcome::Signalled)) => actions.push(format!("killed pid {pid}")),
            Ok((_target, KillOutcome::AlreadyGone)) => {}
            Err(e) => warn!(pid, error = %e, "playbook kill failed or was guardrailed"),
        }
    }

    // 2) Quarantine the executable (quarantine_file refuses system/Apple paths itself).
    if let EventKind::ProcessLaunched(p) = &event.kind {
        if let Some(exe) = &p.exe {
            match redoubt_respond::quarantine_file(exe, &quarantine_dir()) {
                Ok(item) => {
                    let timestamp = now_ms();
                    let record = QuarantineRecord {
                        id: item.id.clone(),
                        original_path: item.original_path.display().to_string(),
                        quarantine_path: item.quarantine_path.display().to_string(),
                        sha256: item.sha256,
                        signature: p.signature,
                        signer: p.signer.clone(),
                        quarantined_ms: timestamp,
                        updated_ms: timestamp,
                        incident_id: Some(incident.id),
                        decision_ts_ms: Some(event.ts_ms),
                        original_mode: item.original_mode,
                        state: QuarantineState::Quarantined,
                        action_result: "quarantined by autonomous playbook".into(),
                    };
                    match st.record_quarantine(record.clone()) {
                        Ok(()) => actions.push(format!(
                            "quarantined {exe} → {} (id {})",
                            item.quarantine_path.display(),
                            item.id
                        )),
                        Err(error) => {
                            let rollback = redoubt_respond::restore_quarantined_file(&record, None);
                            warn!(
                                quarantine_id = %item.id,
                                %error,
                                rollback = ?rollback,
                                "quarantine metadata failed; attempted safe file rollback"
                            );
                        }
                    }
                }
                Err(e) => info!(exe = %exe, reason = %e, "playbook did not quarantine"),
            }
        }
    }

    if actions.is_empty() {
        warn!(incident = incident.id, "INCIDENT playbook triggered but no action was applicable");
    } else {
        warn!(
            incident = incident.id,
            score = incident.score,
            ?actions,
            "INCIDENT CONTAINED by autonomous playbook — {}",
            incident.rationale
        );
    }
    st.mark_contained(&incident.subject, actions);
}

/// The directory quarantined files are moved into.
fn quarantine_dir() -> std::path::PathBuf {
    runtime_dir().join("quarantine")
}

/// Log any MITRE alerts the detection engine raised for an event, tagged with their technique.
fn log_alerts(alerts: &[Alert]) {
    for a in alerts {
        info!(
            rule = %a.rule_id,
            mitre = a.mitre.as_deref().unwrap_or("-"),
            severity = ?a.severity,
            pid = ?a.pid,
            "MITRE alert: {}",
            a.detail
        );
    }
}

/// Emit a decision to the log, loud for denials, quiet for the benign majority.
fn log_decision(event: &Event, decision: &Decision) {
    let subject = match &event.kind {
        EventKind::ProcessLaunched(p) => p.exe.clone().unwrap_or_else(|| p.name.clone()),
        EventKind::FileCreated { path } | EventKind::FileModified { path } => path.clone(),
    };

    match decision.verdict {
        Verdict::Deny => warn!(
            score = decision.score,
            confidence = decision.confidence,
            pid = ?decision.pid,
            subject = %subject,
            reasons = ?decision.reasons,
            "DENY (would block)"
        ),
        Verdict::Allow if decision.escalate => info!(
            score = decision.score,
            pid = ?decision.pid,
            subject = %subject,
            "escalate → Tier-2 strategist"
        ),
        Verdict::Allow => debug!(score = decision.score, subject = %subject, "allow"),
    }
}

/// Whether an environment variable is set to a truthy value (`1`, `true`, `yes`, `on`).
fn env_is_truthy(key: &str) -> bool {
    std::env::var(key)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn init_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt().with_env_filter(filter).with_target(false).init();
}
