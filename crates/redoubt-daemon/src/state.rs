//! Shared daemon state: the brain plus the bookkeeping the command socket reports on.
//!
//! One [`DaemonState`] lives behind a mutex. The event loop calls [`DaemonState::assess`] for
//! every observation; the socket handlers read counters and the decision ring. Centralising it
//! here keeps `main.rs` to pure wiring.

use std::collections::VecDeque;
use std::path::PathBuf;

use redoubt_brain::Brain;
use redoubt_core::{
    now_ms, Alert, AllowRule, AllowRuleKind, AuditRecord, BaselineReport, Decision, DoctorCheck,
    DoctorLevel, DoctorReport, Event, EventKind, FeedbackRecord, FeedbackVerdict, Incident,
    IncidentStatus, Policy, PolicyPreviewReport, PolicyVersion, QuarantineRecord, QuarantineState,
    SignatureStatus, Verdict,
};
use redoubt_core::StrategicAssessment;
use redoubt_incident::{Correlator, Ingest};
use redoubt_ipc::{CommandContext, CommandOrigin, ExportFormat, StatusReport, PROTOCOL_VERSION};
use redoubt_strategist::Strategist;
use redoubt_store::Store;
use tracing::warn;

/// How many recent decisions to retain for `redoubtctl decisions`.
const RING_CAPACITY: usize = 500;
/// How many recent MITRE alerts to retain for `redoubtctl alerts`.
const ALERT_CAPACITY: usize = 500;
/// How many controller audit records to retain in memory (the durable store mirrors these later).
const AUDIT_CAPACITY: usize = 2_000;
const MAX_REMOTE_REQUEST_TTL_MS: u64 = 5 * 60 * 1_000;
const MAX_REMOTE_CLOCK_SKEW_MS: u64 = 60 * 1_000;

pub struct DaemonState {
    brain: Brain,
    baseline_path: PathBuf,
    store: Store,
    decisions: VecDeque<Decision>,
    alerts: VecDeque<Alert>,
    audit: VecDeque<AuditRecord>,
    allow_rules: Vec<AllowRule>,
    correlator: Correlator,
    strategist: Strategist,
    started_ms: u64,
    events_seen: u64,
    denies: u64,
    escalations: u64,
    /// Technique-tagged alerts raised by the detection engine.
    alerts_raised: u64,
    /// Processes autonomously killed by the brain in `Enforce` mode.
    auto_kills: u64,
    /// Observations folded in since the baseline was last persisted.
    unsaved: u64,
    enforcement_pause_until_ms: u64,
}

impl DaemonState {
    pub fn new(mut brain: Brain, baseline_path: PathBuf, store: Store) -> anyhow::Result<Self> {
        let decisions = VecDeque::from(store.load_recent_decisions(RING_CAPACITY)?);
        let alerts = VecDeque::from(store.load_recent_alerts(ALERT_CAPACITY)?);
        let audit = VecDeque::from(store.load_recent_audit(AUDIT_CAPACITY)?);
        let correlator = Correlator::restore(store.load_incidents()?);
        let counts = store.counts()?;
        let allow_rules = store.allow_rules(false)?;
        let baseline_frozen = store
            .setting("baseline_frozen")?
            .as_deref()
            .map(|value| value == "true")
            .unwrap_or(false);
        brain.set_baseline_frozen(baseline_frozen);
        let enforcement_pause_until_ms = store
            .setting("enforcement_pause_until_ms")?
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        Ok(DaemonState {
            brain,
            baseline_path,
            store,
            decisions,
            alerts,
            audit,
            allow_rules,
            correlator,
            strategist: Strategist::new(),
            started_ms: now_ms(),
            events_seen: counts.events,
            denies: counts.denies,
            escalations: counts.escalations,
            alerts_raised: counts.alerts,
            auto_kills: counts.auto_kills,
            unsaved: 0,
            enforcement_pause_until_ms,
        })
    }

    /// Validate remote freshness and consume its command identifier exactly once.
    pub fn validate_request_context(&mut self, context: &CommandContext) -> Result<(), String> {
        if context.request_id.is_empty()
            || context.request_id.len() > 128
            || !context
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
        {
            return Err("invalid request id".into());
        }
        if context.actor.trim().is_empty() || context.actor.len() > 256 {
            return Err("invalid controller identity".into());
        }
        if context.origin != CommandOrigin::Cloud {
            return Ok(());
        }

        let now = now_ms();
        let expires = context
            .expires_ms
            .ok_or_else(|| "remote command has no expiry".to_string())?;
        if context.issued_ms > now.saturating_add(MAX_REMOTE_CLOCK_SKEW_MS) {
            return Err("remote command issue time is too far in the future".into());
        }
        if expires < context.issued_ms
            || expires.saturating_sub(context.issued_ms) > MAX_REMOTE_REQUEST_TTL_MS
        {
            return Err("remote command validity window is invalid".into());
        }
        if now > expires {
            return Err("remote command expired".into());
        }

        match self.store.consume_remote_request(&context.request_id, expires) {
            Ok(true) => {}
            Ok(false) => return Err("remote command replay rejected".into()),
            Err(e) => return Err(format!("could not persist replay protection: {e}")),
        }
        Ok(())
    }

    /// Append an immutable controller-operation record, evicting only the oldest in-memory copy.
    pub fn record_audit(&mut self, record: AuditRecord) {
        if let Err(e) = self.store.record_audit(&record) {
            warn!(error = %e, request_id = %record.request_id, "failed to persist controller audit record");
        }
        self.audit.push_back(record);
        if self.audit.len() > AUDIT_CAPACITY {
            self.audit.pop_front();
        }
    }

    /// The most recent controller operations, oldest first.
    pub fn recent_audit(&self, limit: usize) -> Vec<AuditRecord> {
        let take = limit.min(self.audit.len());
        self.audit
            .iter()
            .skip(self.audit.len() - take)
            .cloned()
            .collect()
    }

    pub fn export_evidence(
        &self,
        format: ExportFormat,
        limit: usize,
        redacted: bool,
    ) -> anyhow::Result<(String, bool)> {
        match format {
            ExportFormat::Json => Ok((self.store.export_json(limit, redacted)?, redacted)),
            ExportFormat::Csv => Ok((self.store.export_csv(limit, redacted)?, redacted)),
            ExportFormat::SupportBundle => Ok((self.store.export_json(limit, true)?, true)),
        }
    }

    pub fn record_quarantine(&mut self, record: QuarantineRecord) -> anyhow::Result<()> {
        self.store.upsert_quarantine(&record)
    }

    pub fn quarantine_list(
        &self,
        include_resolved: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<QuarantineRecord>> {
        self.store.quarantine_list(include_resolved, limit)
    }

    pub fn quarantine(&self, id: &str) -> anyhow::Result<Option<QuarantineRecord>> {
        self.store.quarantine(id)
    }

    pub fn restore_quarantine(
        &mut self,
        id: &str,
        destination: Option<&std::path::Path>,
    ) -> anyhow::Result<QuarantineRecord> {
        let mut record = self
            .store
            .quarantine(id)?
            .ok_or_else(|| anyhow::anyhow!("no quarantine item with id {id}"))?;
        match redoubt_respond::restore_quarantined_file(&record, destination) {
            Ok(path) => {
                record.state = QuarantineState::Restored;
                record.updated_ms = now_ms();
                record.action_result = format!("restored safely to {} (execute bits disabled)", path.display());
                self.store.upsert_quarantine(&record)?;
                self.store.record_response_action(
                    record.incident_id,
                    "quarantine_restore",
                    true,
                    &record.action_result,
                )?;
                Ok(record)
            }
            Err(error) => {
                record.updated_ms = now_ms();
                record.action_result = format!("restore rejected: {error}");
                self.store.upsert_quarantine(&record)?;
                self.store.record_response_action(
                    record.incident_id,
                    "quarantine_restore",
                    false,
                    &record.action_result,
                )?;
                Err(error)
            }
        }
    }

    pub fn delete_quarantine(&mut self, id: &str) -> anyhow::Result<QuarantineRecord> {
        let mut record = self
            .store
            .quarantine(id)?
            .ok_or_else(|| anyhow::anyhow!("no quarantine item with id {id}"))?;
        match redoubt_respond::delete_quarantined_file(&record) {
            Ok(()) => {
                record.state = QuarantineState::Deleted;
                record.updated_ms = now_ms();
                record.action_result = "quarantine payload permanently deleted".into();
                self.store.upsert_quarantine(&record)?;
                self.store.record_response_action(
                    record.incident_id,
                    "quarantine_delete",
                    true,
                    &record.action_result,
                )?;
                Ok(record)
            }
            Err(error) => {
                record.updated_ms = now_ms();
                record.action_result = format!("delete rejected: {error}");
                self.store.upsert_quarantine(&record)?;
                self.store.record_response_action(
                    record.incident_id,
                    "quarantine_delete",
                    false,
                    &record.action_result,
                )?;
                Err(error)
            }
        }
    }

    pub fn add_allow_rule(
        &mut self,
        kind: AllowRuleKind,
        value: String,
        parent: Option<String>,
        reason: String,
        actor: String,
        expires_ms: Option<u64>,
    ) -> anyhow::Result<AllowRule> {
        let value = value.trim().to_string();
        let reason = reason.trim().to_string();
        if value.is_empty() || reason.is_empty() {
            anyhow::bail!("allow rule value and reason are required");
        }
        if let Some(expiry) = expires_ms {
            if expiry <= now_ms() || expiry > now_ms().saturating_add(365 * 86_400_000) {
                anyhow::bail!("allow rule expiry must be in the next 365 days");
            }
        }
        match kind {
            AllowRuleKind::Sha256 => {
                if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    anyhow::bail!("SHA-256 allow value must be exactly 64 hexadecimal characters");
                }
            }
            AllowRuleKind::ExactPath => validate_allow_path(&value)?,
            AllowRuleKind::Signer => {
                if !(value == "apple"
                    || value.starts_with("team:")
                    || value.starts_with("authority:"))
                {
                    anyhow::bail!("signer must be apple, team:<id>, or authority:<name>");
                }
            }
            AllowRuleKind::ParentChild => {
                let parent = parent.as_deref().unwrap_or_default().trim();
                if parent.is_empty() {
                    anyhow::bail!("parent-child allow rules require a parent process name");
                }
                if std::path::Path::new(&value).is_absolute() {
                    validate_allow_path(&value)?;
                }
            }
        }
        let rule = AllowRule {
            id: format!("allow-{}", uuid::Uuid::new_v4()),
            kind,
            value,
            parent,
            reason,
            actor,
            created_ms: now_ms(),
            expires_ms,
            enabled: true,
        };
        self.store.add_allow_rule(&rule)?;
        self.allow_rules.push(rule.clone());
        Ok(rule)
    }

    pub fn allow_rules(&self) -> Vec<AllowRule> {
        self.allow_rules
            .iter()
            .filter(|rule| rule.enabled && rule.expires_ms.map(|expiry| expiry >= now_ms()).unwrap_or(true))
            .cloned()
            .collect()
    }

    pub fn delete_allow_rule(&mut self, id: &str) -> anyhow::Result<bool> {
        let deleted = self.store.delete_allow_rule(id)?;
        self.allow_rules.retain(|rule| rule.id != id);
        Ok(deleted)
    }

    fn matching_allow_rule(&self, event: &Event) -> Option<AllowRule> {
        let (path, name, parent, signer) = match &event.kind {
            EventKind::ProcessLaunched(process) => (
                process.exe.as_deref(),
                Some(process.name.as_str()),
                process.parent_name.as_deref(),
                process.signer.as_deref(),
            ),
            EventKind::FileCreated { path } | EventKind::FileModified { path } => {
                (Some(path.as_str()), None, None, None)
            }
        };
        self.allow_rules().into_iter().find(|rule| match rule.kind {
            AllowRuleKind::ExactPath => path == Some(rule.value.as_str()),
            AllowRuleKind::Signer => signer == Some(rule.value.as_str()),
            AllowRuleKind::ParentChild => {
                parent
                    .map(|parent| {
                        rule.parent
                            .as_deref()
                            .map(|expected| parent.eq_ignore_ascii_case(expected))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false)
                    && (path == Some(rule.value.as_str())
                        || name
                            .map(|name| name.eq_ignore_ascii_case(&rule.value))
                            .unwrap_or(false))
            }
            AllowRuleKind::Sha256 => path
                .and_then(|path| redoubt_respond::sha256_file(std::path::Path::new(path)).ok())
                .map(|hash| hash.eq_ignore_ascii_case(&rule.value))
                .unwrap_or(false),
        })
    }

    pub fn incident(&self, id: u64) -> Option<Incident> {
        self.correlator.incident(id)
    }

    pub fn set_incident_status(
        &mut self,
        id: u64,
        status: IncidentStatus,
        reason: &str,
    ) -> anyhow::Result<Incident> {
        if reason.trim().is_empty() {
            anyhow::bail!("an operator reason is required");
        }
        let incident = self
            .correlator
            .set_status(id, status, reason)
            .ok_or_else(|| anyhow::anyhow!("no incident with id {id}"))?;
        self.store.upsert_incident(&incident)?;
        self.store.record_response_action(
            Some(id),
            "incident_status",
            true,
            &format!("{:?}: {reason}", status).to_lowercase(),
        )?;
        Ok(incident)
    }

    pub fn record_feedback(
        &mut self,
        incident_id: u64,
        verdict: FeedbackVerdict,
        reason: &str,
        actor: &str,
    ) -> anyhow::Result<FeedbackRecord> {
        if reason.trim().is_empty() {
            anyhow::bail!("a feedback reason is required");
        }
        let incident = self
            .correlator
            .incident(incident_id)
            .ok_or_else(|| anyhow::anyhow!("no incident with id {incident_id}"))?;
        let feedback = FeedbackRecord {
            id: format!("feedback-{}", uuid::Uuid::new_v4()),
            incident_id,
            verdict,
            reason: reason.trim().into(),
            actor: actor.into(),
            created_ms: now_ms(),
        };
        self.store.record_feedback(&feedback)?;
        match verdict {
            FeedbackVerdict::Benign => {
                self.brain.mark_path_benign(&incident.subject);
                self.set_incident_status(incident_id, IncidentStatus::Dismissed, reason)?;
            }
            FeedbackVerdict::Malicious => {
                self.brain.mark_path_malicious(&incident.subject);
                if matches!(incident.status, IncidentStatus::Dismissed | IncidentStatus::Acknowledged)
                {
                    self.set_incident_status(incident_id, IncidentStatus::Open, reason)?;
                }
            }
        }
        self.save();
        Ok(feedback)
    }

    pub fn baseline_report(&self) -> BaselineReport {
        let baseline = self.brain.baseline();
        BaselineReport {
            total_launches: baseline.total_launches,
            unique_paths: baseline.paths.len(),
            confidence: baseline.confidence(),
            frozen: self.brain.baseline_frozen(),
        }
    }

    pub fn freeze_baseline(&mut self, frozen: bool) -> anyhow::Result<BaselineReport> {
        self.store
            .set_setting("baseline_frozen", if frozen { "true" } else { "false" })?;
        self.brain.set_baseline_frozen(frozen);
        Ok(self.baseline_report())
    }

    pub fn reset_baseline(&mut self) -> anyhow::Result<BaselineReport> {
        self.brain.reset_baseline();
        self.save();
        Ok(self.baseline_report())
    }

    pub fn rebuild_baseline(&mut self) -> anyhow::Result<BaselineReport> {
        let history = self.store.load_learning_history(100_000)?;
        self.brain.reset_baseline();
        for (event, decision) in history {
            self.brain.learn(&event, decision.score);
        }
        self.save();
        Ok(self.baseline_report())
    }

    pub fn pause_enforcement(&mut self, seconds: u64) -> anyhow::Result<u64> {
        if !(1..=86_400).contains(&seconds) {
            anyhow::bail!("enforcement pause must be between 1 second and 24 hours");
        }
        self.enforcement_pause_until_ms = now_ms().saturating_add(seconds * 1_000);
        self.store.set_setting(
            "enforcement_pause_until_ms",
            &self.enforcement_pause_until_ms.to_string(),
        )?;
        Ok(self.enforcement_pause_until_ms)
    }

    pub fn resume_enforcement(&mut self) -> anyhow::Result<()> {
        self.enforcement_pause_until_ms = 0;
        self.store.set_setting("enforcement_pause_until_ms", "0")
    }

    pub fn effective_policy(&self) -> Policy {
        let mut policy = self.policy();
        if now_ms() < self.enforcement_pause_until_ms {
            policy.enforcement = redoubt_core::EnforcementMode::Monitor;
        }
        policy
    }

    /// Record that the brain autonomously terminated a process.
    pub fn record_auto_kill(&mut self) {
        self.auto_kills = self.auto_kills.saturating_add(1);
        if let Err(e) = self.store.increment_counter("auto_kills") {
            warn!(error = %e, "failed to persist auto-kill counter");
        }
    }

    pub fn record_response_action(
        &mut self,
        incident_id: Option<u64>,
        action: &str,
        success: bool,
        detail: &str,
    ) {
        if let Err(e) = self
            .store
            .record_response_action(incident_id, action, success, detail)
        {
            warn!(error = %e, action, "failed to persist response action");
        }
    }

    /// Store technique-tagged alerts from the detection engine (newest kept, oldest evicted).
    pub fn record_alerts(&mut self, new: Vec<Alert>) {
        if let Err(e) = self.store.record_alerts(&new) {
            warn!(error = %e, "failed to persist alerts");
        }
        for alert in new {
            self.alerts_raised = self.alerts_raised.saturating_add(1);
            self.alerts.push_back(alert);
            if self.alerts.len() > ALERT_CAPACITY {
                self.alerts.pop_front();
            }
        }
    }

    /// The most recent `limit` alerts, oldest first.
    pub fn recent_alerts(&self, limit: usize) -> Vec<Alert> {
        let take = limit.min(self.alerts.len());
        self.alerts.iter().skip(self.alerts.len() - take).cloned().collect()
    }

    /// Fold an event's alerts and decision into incident correlation, returning what to do next.
    pub fn correlate(&mut self, event: &Event, alerts: &[Alert], decision: &Decision) -> Option<Ingest> {
        let ingest = self.correlator.ingest(event, alerts, decision);
        if let Some(ingest) = &ingest {
            if let Err(e) = self.store.upsert_incident(&ingest.incident) {
                warn!(error = %e, incident = ingest.incident.id, "failed to persist incident");
            }
        }
        ingest
    }

    /// Record that a playbook contained an incident about `subject`.
    pub fn mark_contained(&mut self, subject: &str, actions: Vec<String>) {
        if let Some(incident) = self.correlator.mark_contained(subject, actions.clone()) {
            if let Err(e) = self.store.upsert_incident(&incident) {
                warn!(error = %e, incident = incident.id, "failed to persist contained incident");
            }
            for action in actions {
                if let Err(e) = self.store.record_response_action(
                    Some(incident.id),
                    "playbook",
                    true,
                    &action,
                ) {
                    warn!(error = %e, incident = incident.id, "failed to persist response action");
                }
            }
        }
    }

    /// The most recent `limit` incidents, oldest first.
    pub fn recent_incidents(&self, limit: usize) -> Vec<Incident> {
        self.correlator.recent(limit)
    }

    /// The strategist's on-device assessment of one incident by id, if it exists.
    pub fn assess_incident(&mut self, incident_id: u64) -> Option<StrategicAssessment> {
        let assessment = self.correlator
            .recent(usize::MAX)
            .into_iter()
            .find(|i| i.id == incident_id)
            .map(|i| self.strategist.assess(&i));
        if let Some(assessment) = &assessment {
            if let Err(e) = self.store.record_assessment(assessment) {
                warn!(error = %e, incident = incident_id, "failed to persist strategic assessment");
            }
        }
        assessment
    }

    /// Run one event through the brain, record the decision, and update counters.
    pub fn assess(&mut self, event: &Event, alerts: &mut Vec<Alert>) -> Decision {
        let allow_rule = self.matching_allow_rule(event);
        let mut decision = self.brain.assess(event);
        if let Some(rule) = allow_rule {
            alerts.clear();
            decision.verdict = Verdict::Allow;
            decision.score = 0.0;
            decision.escalate = false;
            decision.reasons = vec![format!(
                "matched scoped allow rule {} ({:?}): {}",
                rule.id, rule.kind, rule.reason
            )];
        }

        if let Err(e) = self.store.record_observation(event, &decision) {
            warn!(error = %e, "failed to atomically persist security observation and decision");
        }

        self.events_seen += 1;
        if decision.verdict == Verdict::Deny {
            self.denies += 1;
        }
        if decision.escalate {
            self.escalations += 1;
        }

        self.decisions.push_back(decision.clone());
        if self.decisions.len() > RING_CAPACITY {
            self.decisions.pop_front();
        }
        self.unsaved += 1;

        decision
    }

    /// Persist the learned baseline if enough has accumulated since the last save.
    pub fn maybe_save(&mut self, every: u64) {
        if self.unsaved >= every {
            self.save();
        }
    }

    /// Persist the learned baseline now (also called on shutdown).
    pub fn save(&mut self) {
        match self.brain.baseline().save(&self.baseline_path) {
            Ok(()) => self.unsaved = 0,
            Err(e) => warn!(error = %e, path = %self.baseline_path.display(), "failed to persist baseline"),
        }
    }

    /// Swap the active policy (from a `SetPolicy` command). Rule-based signals retune
    /// immediately; watch-directory changes take effect on the next daemon restart.
    pub fn set_policy(&mut self, policy: Policy, actor: &str) -> anyhow::Result<i64> {
        let version = self.store.activate_policy(&policy, actor)?;
        self.brain.set_policy(policy);
        Ok(version)
    }

    pub fn policy_history(&self, limit: usize) -> anyhow::Result<Vec<PolicyVersion>> {
        self.store.policy_history(limit)
    }

    pub fn rollback_policy(&mut self, version: i64, actor: &str) -> anyhow::Result<Policy> {
        let policy = self.store.rollback_policy(version, actor)?;
        self.brain.set_policy(policy.clone());
        Ok(policy)
    }

    /// Compare a candidate policy with the active policy against retained events without changing
    /// either the live policy or adaptive baseline.
    pub fn preview_policy(
        &self,
        policy: Policy,
        limit: usize,
    ) -> anyhow::Result<PolicyPreviewReport> {
        policy.validate().map_err(anyhow::Error::msg)?;
        let history = self.store.load_learning_history(limit.clamp(1, 100_000))?;
        let mut current = self.brain.clone();
        let mut proposed = self.brain.clone();
        current.set_baseline_frozen(true);
        proposed.set_baseline_frozen(true);
        proposed.set_policy(policy);

        let mut report = PolicyPreviewReport {
            evaluated_events: history.len(),
            current_denies: 0,
            proposed_denies: 0,
            newly_denied: 0,
            newly_allowed: 0,
        };
        for (event, _) in history {
            let old = current.assess(&event).verdict;
            let new = proposed.assess(&event).verdict;
            report.current_denies += usize::from(old == Verdict::Deny);
            report.proposed_denies += usize::from(new == Verdict::Deny);
            report.newly_denied += usize::from(old == Verdict::Allow && new == Verdict::Deny);
            report.newly_allowed += usize::from(old == Verdict::Deny && new == Verdict::Allow);
        }
        Ok(report)
    }

    pub fn doctor_report(&mut self) -> DoctorReport {
        let mut checks = Vec::new();
        checks.push(doctor_check(
            "daemon",
            DoctorLevel::Pass,
            "Daemon is reachable",
            format!(
                "redoubtd {} has been running for {} ms",
                env!("CARGO_PKG_VERSION"),
                now_ms().saturating_sub(self.started_ms)
            ),
            None,
        ));

        let model = match self.brain.model_id() {
            Some(model) => doctor_check(
                "model",
                DoctorLevel::Pass,
                "Embedded decision model is loaded",
                format!("active model: {model}"),
                None,
            ),
            None => doctor_check(
                "model",
                DoctorLevel::Warning,
                "No trained decision model is loaded",
                "rules and adaptive heuristics remain active",
                Some("restore the packaged model or reinstall Redoubt".into()),
            ),
        };
        checks.push(model);

        let capability_detail = if cfg!(target_os = "macos") {
            "400 ms process polling and file notifications are active; pre-exec AUTH and file-read attribution require Apple's Endpoint Security entitlement"
        } else if cfg!(target_os = "windows") {
            "400 ms process polling, file notifications, Authenticode enrichment, and outbound-connection hunting are active; pre-execution blocking is unavailable"
        } else {
            "400 ms process polling, file notifications, and package provenance are active; short-lived processes can be missed"
        };
        checks.push(doctor_check(
            "sensor_coverage",
            DoctorLevel::Warning,
            "Sensor is reactive polling, not pre-execution prevention",
            capability_detail,
            Some("keep monitor/enforce expectations scoped to detect-and-kill coverage".into()),
        ));

        let policy = self.policy();
        let (watched, missing): (Vec<_>, Vec<_>) = policy
            .watch_dirs
            .iter()
            .partition(|path| std::path::Path::new(path.as_str()).is_dir());
        checks.push(doctor_check(
            "watch_paths",
            if missing.is_empty() {
                DoctorLevel::Pass
            } else {
                DoctorLevel::Warning
            },
            format!("{} of {} configured paths exist", watched.len(), policy.watch_dirs.len()),
            format!(
                "watched: {}; unavailable: {}",
                join_paths(&watched),
                join_paths(&missing)
            ),
            (!missing.is_empty()).then(|| {
                "create intended user watch directories or remove obsolete paths from policy".into()
            }),
        ));

        match self.store.integrity_check() {
            Ok(()) => checks.push(doctor_check(
                "database",
                DoctorLevel::Pass,
                "Evidence database passed SQLite integrity checks",
                format!("{}; schema v3", self.store.path().display()),
                None,
            )),
            Err(error) => checks.push(doctor_check(
                "database",
                DoctorLevel::Fail,
                "Evidence database integrity check failed",
                error.to_string(),
                Some("stop redoubtd, preserve state.db for support, and restore from backup".into()),
            )),
        }

        let persistence_ms = now_ms();
        checks.push(match self
            .store
            .set_setting("last_doctor_persistence_ms", &persistence_ms.to_string())
        {
            Ok(()) => doctor_check(
                "persistence_write",
                DoctorLevel::Pass,
                "Evidence persistence smoke test succeeded",
                format!("committed at {persistence_ms}"),
                None,
            ),
            Err(error) => doctor_check(
                "persistence_write",
                DoctorLevel::Fail,
                "Evidence persistence smoke test failed",
                error.to_string(),
                Some("check disk space, ownership, and filesystem health for ~/.redoubt".into()),
            ),
        });
        checks.push(match self.brain.baseline().save(&self.baseline_path) {
            Ok(()) => doctor_check(
                "baseline_write",
                DoctorLevel::Pass,
                "Adaptive baseline is writable",
                self.baseline_path.display().to_string(),
                None,
            ),
            Err(error) => doctor_check(
                "baseline_write",
                DoctorLevel::Fail,
                "Adaptive baseline persistence failed",
                error.to_string(),
                Some("verify ~/.redoubt ownership and free disk space, then rerun doctor".into()),
            ),
        });

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::metadata(self.store.path()) {
                Ok(metadata) if metadata.permissions().mode() & 0o077 == 0 => checks.push(
                    doctor_check(
                        "database_permissions",
                        DoctorLevel::Pass,
                        "Evidence database is owner-only",
                        format!("mode {:o}", metadata.permissions().mode() & 0o777),
                        None,
                    ),
                ),
                Ok(metadata) => checks.push(doctor_check(
                    "database_permissions",
                    DoctorLevel::Fail,
                    "Evidence database permissions are too broad",
                    format!("mode {:o}", metadata.permissions().mode() & 0o777),
                    Some(format!("chmod 600 {}", self.store.path().display())),
                )),
                Err(error) => checks.push(doctor_check(
                    "database_permissions",
                    DoctorLevel::Fail,
                    "Cannot inspect evidence database permissions",
                    error.to_string(),
                    Some("verify ~/.redoubt exists and is owned by the current user".into()),
                )),
            }
        }

        let quarantine = self.store.quarantine_list(false, 10_000);
        match quarantine {
            Ok(items) => {
                let damaged: Vec<String> = items
                    .iter()
                    .filter_map(|item| {
                        let path = std::path::Path::new(&item.quarantine_path);
                        match redoubt_respond::sha256_file(path) {
                            Ok(hash) if hash == item.sha256 => None,
                            Ok(_) => Some(format!("{} (hash mismatch)", item.id)),
                            Err(error) => Some(format!("{} ({error})", item.id)),
                        }
                    })
                    .collect();
                checks.push(doctor_check(
                    "quarantine",
                    if damaged.is_empty() {
                        DoctorLevel::Pass
                    } else {
                        DoctorLevel::Fail
                    },
                    format!("{} active quarantine item(s), {} damaged", items.len(), damaged.len()),
                    if damaged.is_empty() {
                        "all active payloads are present and match their recorded SHA-256".into()
                    } else {
                        damaged.join(", ")
                    },
                    (!damaged.is_empty()).then(|| {
                        "do not restore damaged items; export a support bundle and investigate disk tampering".into()
                    }),
                ));
            }
            Err(error) => checks.push(doctor_check(
                "quarantine",
                DoctorLevel::Fail,
                "Could not inspect quarantine",
                error.to_string(),
                Some("run database recovery before attempting restore or delete".into()),
            )),
        }

        let runtime = redoubt_ipc::runtime_dir();
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let available = disks
            .iter()
            .filter(|disk| runtime.starts_with(disk.mount_point()))
            .max_by_key(|disk| disk.mount_point().components().count())
            .map(|disk| disk.available_space());
        checks.push(match available {
            Some(bytes) if bytes >= 512 * 1024 * 1024 => doctor_check(
                "disk_space",
                DoctorLevel::Pass,
                "Sufficient disk space is available",
                format!("{} MiB free", bytes / 1024 / 1024),
                None,
            ),
            Some(bytes) => doctor_check(
                "disk_space",
                DoctorLevel::Warning,
                "Disk space is low",
                format!("{} MiB free", bytes / 1024 / 1024),
                Some("free at least 512 MiB so evidence and quarantine writes remain reliable".into()),
            ),
            None => doctor_check(
                "disk_space",
                DoctorLevel::Warning,
                "Could not determine free disk space",
                runtime.display().to_string(),
                Some("check free space on the volume containing ~/.redoubt".into()),
            ),
        });

        checks.push(cloud_doctor_check(&runtime));

        for (id, tool, required_for) in platform_tools() {
            checks.push(if tool_available(tool) {
                doctor_check(
                    id,
                    DoctorLevel::Pass,
                    format!("{tool} is available"),
                    required_for,
                    None,
                )
            } else {
                doctor_check(
                    id,
                    DoctorLevel::Warning,
                    format!("{tool} is unavailable"),
                    format!("degraded capability: {required_for}"),
                    Some(format!("install {tool} or ensure it is on PATH")),
                )
            });
        }
        #[cfg(target_os = "linux")]
        checks.push(if tool_available("dpkg-query") || tool_available("rpm") {
            doctor_check(
                "tool_package_provenance",
                DoctorLevel::Pass,
                "A supported package provenance tool is available",
                "dpkg-query/dpkg or rpm can verify package-owned executables",
                None,
            )
        } else {
            doctor_check(
                "tool_package_provenance",
                DoctorLevel::Warning,
                "No supported package provenance tool is available",
                "executable trust falls back to path and behavior signals",
                Some("install dpkg tools or rpm for package provenance verification".into()),
            )
        });

        DoctorReport {
            generated_ms: now_ms(),
            platform: std::env::consts::OS.into(),
            checks,
        }
    }

    /// Carry out the reversible local containment available without OS-specific entitlements.
    /// A PID is killed only when its current executable still matches the incident subject.
    pub fn contain_incident(&mut self, id: u64, reason: &str) -> anyhow::Result<Incident> {
        if reason.trim().is_empty() {
            anyhow::bail!("an operator reason is required");
        }
        let incident = self
            .incident(id)
            .ok_or_else(|| anyhow::anyhow!("no incident with id {id}"))?;
        let mut actions = Vec::new();
        let mut failures = Vec::new();
        if let Some(pid) = incident.pid {
            let policy = self.policy();
            match redoubt_respond::validate_manual_kill(
                pid,
                &policy,
                i32::try_from(std::process::id()).unwrap_or(i32::MAX),
            ) {
                Ok(target)
                    if target.executable.as_deref() == Some(incident.subject.as_str()) =>
                {
                    match redoubt_respond::kill_process(pid) {
                        Ok(redoubt_respond::KillOutcome::Signalled) => {
                            actions.push(format!("killed pid {pid}"));
                            self.store.record_response_action(
                                Some(id),
                                "incident_contain_kill",
                                true,
                                &format!("killed {} after identity revalidation", incident.subject),
                            )?;
                        }
                        Ok(redoubt_respond::KillOutcome::AlreadyGone) => {
                            self.store.record_response_action(
                                Some(id),
                                "incident_contain_kill",
                                true,
                                &format!("pid {pid} already exited"),
                            )?;
                        }
                        Err(error) => {
                            failures.push(format!("kill failed: {error}"));
                            self.store.record_response_action(
                                Some(id),
                                "incident_contain_kill",
                                false,
                                &error.to_string(),
                            )?;
                        }
                    }
                }
                Ok(target) => {
                    failures.push("kill refused because the PID identity changed".into());
                    self.store.record_response_action(
                        Some(id),
                        "incident_contain_kill",
                        false,
                        &format!(
                            "stale/reused pid refused: incident subject {} but pid now resolves to {}",
                            incident.subject,
                            target.executable.as_deref().unwrap_or("unknown")
                        ),
                    )?;
                }
                Err(error) => {
                    failures.push(format!("kill unavailable: {error}"));
                    self.store.record_response_action(
                        Some(id),
                        "incident_contain_kill",
                        false,
                        &error.to_string(),
                    )?;
                }
            }
        }

        let subject = std::path::Path::new(&incident.subject);
        if subject.is_absolute() && subject.is_file() {
            match redoubt_respond::quarantine_file(
                &incident.subject,
                &redoubt_ipc::runtime_dir().join("quarantine"),
            ) {
                Ok(item) => {
                    let timestamp = now_ms();
                    let record = QuarantineRecord {
                        id: item.id.clone(),
                        original_path: item.original_path.display().to_string(),
                        quarantine_path: item.quarantine_path.display().to_string(),
                        sha256: item.sha256,
                        signature: SignatureStatus::Unknown,
                        signer: None,
                        quarantined_ms: timestamp,
                        updated_ms: timestamp,
                        incident_id: Some(id),
                        decision_ts_ms: None,
                        original_mode: item.original_mode,
                        state: QuarantineState::Quarantined,
                        action_result: format!("operator containment: {}", reason.trim()),
                    };
                    if let Err(error) = self.store.upsert_quarantine(&record) {
                        let rollback = redoubt_respond::restore_quarantined_file(&record, None);
                        return match rollback {
                            Ok(_) => Err(error.context(
                                "quarantine metadata failed; file move was rolled back safely",
                            )),
                            Err(rollback_error) => Err(anyhow::anyhow!(
                                "quarantine metadata failed ({error}) and rollback failed ({rollback_error}); payload remains at {}",
                                record.quarantine_path
                            )),
                        };
                    }
                    self.store.record_response_action(
                        Some(id),
                        "incident_contain_quarantine",
                        true,
                        &format!("quarantined {} as {}", incident.subject, item.id),
                    )?;
                    actions.push(format!("quarantined {} (id {})", incident.subject, item.id));
                }
                Err(error) => {
                    failures.push(format!("quarantine failed: {error}"));
                    self.store.record_response_action(
                        Some(id),
                        "incident_contain_quarantine",
                        false,
                        &error.to_string(),
                    )?;
                }
            }
        }

        if actions.is_empty() {
            anyhow::bail!(
                "no safe containment action was applicable: {}",
                if failures.is_empty() {
                    "the PID is gone and the subject is unavailable".into()
                } else {
                    failures.join("; ")
                }
            );
        }
        actions.extend(failures.into_iter().map(|failure| format!("partial containment: {failure}")));
        self.set_incident_status(id, IncidentStatus::Contained, reason)?;
        let contained = self
            .correlator
            .add_actions(id, actions)
            .ok_or_else(|| anyhow::anyhow!("incident disappeared during containment"))?;
        self.store.upsert_incident(&contained)?;
        Ok(contained)
    }

    /// A clone of the active policy for `GetPolicy`.
    pub fn policy(&self) -> Policy {
        self.brain.policy().clone()
    }

    /// The most recent `limit` decisions, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<Decision> {
        let take = limit.min(self.decisions.len());
        self.decisions
            .iter()
            .skip(self.decisions.len() - take)
            .cloned()
            .collect()
    }

    /// A health + learning summary for `redoubtctl status`.
    pub fn status(&self) -> StatusReport {
        let baseline = self.brain.baseline();
        StatusReport {
            protocol_version: PROTOCOL_VERSION,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_ms: now_ms().saturating_sub(self.started_ms),
            sensor: "poll".to_string(),
            model_id: self.brain.model_id().map(|s| s.to_string()),
            enforcement: if now_ms() < self.enforcement_pause_until_ms {
                format!("paused_until_{}", self.enforcement_pause_until_ms)
            } else {
                format!("{:?}", self.brain.policy().enforcement).to_lowercase()
            },
            events_seen: self.events_seen,
            decisions_made: self.events_seen,
            denies: self.denies,
            escalations: self.escalations,
            alerts_raised: self.alerts_raised,
            incidents: self.correlator.count() as u64,
            auto_kills: self.auto_kills,
            baseline_total_launches: baseline.total_launches,
            baseline_confidence: baseline.confidence(),
        }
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

fn join_paths(paths: &[&String]) -> String {
    if paths.is_empty() {
        "(none)".into()
    } else {
        paths
            .iter()
            .map(|path| path.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn cloud_doctor_check(runtime: &std::path::Path) -> DoctorCheck {
    let Ok(endpoint) = std::env::var("REDOUBT_CLOUD_ENDPOINT") else {
        return doctor_check(
            "cloud",
            DoctorLevel::Pass,
            "Cloud control is disabled (local-only mode)",
            "no endpoint telemetry leaves this machine".to_string(),
            None,
        );
    };
    let mut config = redoubt_cloud::CloudConfig::new(endpoint, runtime);
    if let Some(path) = std::env::var_os("REDOUBT_CLOUD_CLIENT_CERT") {
        config.client_certificate_path = path.into();
    }
    if let Some(path) = std::env::var_os("REDOUBT_CLOUD_CLIENT_KEY") {
        config.client_private_key_path = path.into();
    }
    config.ca_certificate_path = std::env::var_os("REDOUBT_CLOUD_CA_CERT").map(Into::into);
    config.server_name = std::env::var("REDOUBT_CLOUD_SERVER_NAME").ok();
    match config.validate() {
        Ok(()) => doctor_check(
            "cloud",
            DoctorLevel::Pass,
            "Cloud mTLS enrollment material is configured",
            "endpoint, client certificate, private key permissions, and optional CA passed validation",
            None,
        ),
        Err(error) => doctor_check(
            "cloud",
            DoctorLevel::Fail,
            "Cloud control is configured but enrollment is invalid",
            error.to_string(),
            Some("repair the endpoint certificate/key/CA paths or unset REDOUBT_CLOUD_ENDPOINT".into()),
        ),
    }
}

fn platform_tools() -> Vec<(&'static str, &'static str, &'static str)> {
    #[cfg(target_os = "macos")]
    {
        vec![
            ("tool_codesign", "codesign", "macOS executable provenance verification"),
            ("tool_lsof", "lsof", "outbound connection hunting"),
            ("tool_launchctl", "launchctl", "LaunchAgent service management"),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            ("tool_lsof", "lsof", "outbound connection hunting"),
            ("tool_systemctl", "systemctl", "systemd user-service management"),
        ]
    }
    #[cfg(target_os = "windows")]
    {
        vec![
            ("tool_schtasks", "schtasks", "Scheduled Task service management"),
            ("tool_powershell", "powershell", "installation and service diagnostics"),
            ("tool_icacls", "icacls", "owner-only state directory and database ACLs"),
        ]
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        Vec::new()
    }
}

fn tool_available(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into())
            .split(';')
            .map(|extension| extension.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    std::env::split_paths(&path).any(|directory| {
        extensions.iter().any(|extension| {
            let candidate = if extension.is_empty() {
                directory.join(name)
            } else {
                directory.join(format!("{name}{extension}"))
            };
            candidate.is_file()
        })
    })
}

fn validate_allow_path(path: &str) -> anyhow::Result<()> {
    let path = std::path::Path::new(path);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        anyhow::bail!("allow path must be absolute and cannot contain '..'");
    }
    let display = path.display().to_string();
    if redoubt_respond::is_protected_path(&display) {
        anyhow::bail!("refusing to allowlist a protected system path");
    }
    if display.starts_with(&redoubt_ipc::runtime_dir().display().to_string()) {
        anyhow::bail!("refusing to allowlist Redoubt's own runtime or decoy paths");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_brain::HostBaseline;
    use redoubt_core::{
        DecisionSource, EnforcementMode, ProcessInfo, Severity, SignatureStatus,
    };
    use redoubt_ipc::{CommandOrigin, ControllerRole};
    use redoubt_store::RetentionPolicy;

    fn test_state(label: &str) -> (PathBuf, DaemonState) {
        let dir = std::env::temp_dir().join(format!(
            "redoubt-state-{label}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(dir.join("state.db"), RetentionPolicy::default()).unwrap();
        let brain = Brain::new(Policy::default(), HostBaseline::default());
        let state = DaemonState::new(brain, dir.join("baseline.json"), store).unwrap();
        (dir, state)
    }

    fn launch(path: &str, pid: i32) -> Event {
        Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid,
            ppid: 1,
            name: std::path::Path::new(path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            exe: Some(path.into()),
            cmd: vec![path.into()],
            parent_name: Some("curl".into()),
            signature: SignatureStatus::Unsigned,
            signer: None,
        }))
    }

    fn alert(pid: i32) -> Alert {
        Alert {
            ts_ms: now_ms(),
            rule_id: "test_alert".into(),
            title: "test".into(),
            severity: Severity::High,
            mitre: Some("T1204".into()),
            detail: "test".into(),
            pid: Some(pid),
        }
    }

    #[test]
    fn scoped_allow_rule_overrides_only_the_matching_event() {
        let (dir, mut state) = test_state("allow");
        let allowed_path = dir.join("known-tool").display().to_string();
        let other_path = dir.join("other-tool").display().to_string();
        let first = launch(&allowed_path, 42);
        let mut first_alerts = vec![alert(42)];
        assert_eq!(state.assess(&first, &mut first_alerts).verdict, Verdict::Deny);

        state
            .add_allow_rule(
                AllowRuleKind::ExactPath,
                allowed_path.clone(),
                None,
                "known internal tool".into(),
                "test".into(),
                None,
            )
            .unwrap();
        let mut allowed_alerts = vec![alert(43)];
        let allowed = state.assess(&launch(&allowed_path, 43), &mut allowed_alerts);
        assert_eq!(allowed.verdict, Verdict::Allow);
        assert!(allowed_alerts.is_empty());

        let mut other_alerts = vec![alert(44)];
        assert_eq!(
            state.assess(&launch(&other_path, 44), &mut other_alerts).verdict,
            Verdict::Deny
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn feedback_updates_incident_lifecycle_and_learning() {
        let (dir, mut state) = test_state("feedback");
        let path = dir.join("flagged-tool").display().to_string();
        let event = launch(&path, 55);
        let mut alerts = vec![alert(55)];
        let decision = state.assess(&event, &mut alerts);
        let incident = state.correlate(&event, &alerts, &decision).unwrap().incident;
        let feedback = state
            .record_feedback(
                incident.id,
                FeedbackVerdict::Benign,
                "verified local build",
                "test",
            )
            .unwrap();
        assert_eq!(feedback.verdict, FeedbackVerdict::Benign);
        assert_eq!(
            state.incident(incident.id).unwrap().status,
            IncidentStatus::Dismissed
        );
        assert!(state.baseline_report().unique_paths >= 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn enforcement_pause_expires_without_changing_the_policy() {
        let (dir, mut state) = test_state("pause");
        let mut policy = state.policy();
        policy.enforcement = EnforcementMode::Enforce;
        state.set_policy(policy, "test").unwrap();
        state.pause_enforcement(60).unwrap();
        assert_eq!(state.effective_policy().enforcement, EnforcementMode::Monitor);
        assert_eq!(state.policy().enforcement, EnforcementMode::Enforce);
        state.resume_enforcement().unwrap();
        assert_eq!(state.effective_policy().enforcement, EnforcementMode::Enforce);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn policy_preview_is_non_mutating_and_uses_retained_history() {
        let (dir, mut state) = test_state("preview");
        let path = dir.join("preview-tool").display().to_string();
        let mut alerts = Vec::new();
        state.assess(&launch(&path, 77), &mut alerts);
        let before = state.policy();
        let mut candidate = before.clone();
        candidate.suspicious_dirs.push(dir.display().to_string());
        let report = state.preview_policy(candidate, 100).unwrap();
        assert_eq!(report.evaluated_events, 1);
        assert_eq!(state.policy().suspicious_dirs, before.suspicious_dirs);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn remote_request_ids_are_persistently_single_use() {
        let (dir, mut state) = test_state("replay");
        let now = now_ms();
        let context = CommandContext {
            request_id: "remote-request-1".into(),
            actor: "controller:test".into(),
            role: ControllerRole::Reader,
            origin: CommandOrigin::Cloud,
            issued_ms: now,
            expires_ms: Some(now + 60_000),
        };
        state.validate_request_context(&context).unwrap();
        assert!(state.validate_request_context(&context).is_err());

        let expired = CommandContext {
            request_id: "remote-request-expired".into(),
            issued_ms: now.saturating_sub(120_000),
            expires_ms: Some(now.saturating_sub(60_000)),
            ..context
        };
        assert!(state.validate_request_context(&expired).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_mismatched_or_self_pid_cannot_be_contained_by_kill() {
        let (dir, mut state) = test_state("stale-pid");
        let subject = dir.join("missing-payload").display().to_string();
        let pid = i32::try_from(std::process::id()).unwrap();
        let event = launch(&subject, pid);
        let decision = Decision {
            ts_ms: now_ms(),
            verdict: Verdict::Deny,
            score: 1.0,
            confidence: 1.0,
            reasons: vec!["test".into()],
            source: DecisionSource::Rules,
            escalate: false,
            pid: Some(pid),
        };
        let incident = state
            .correlate(&event, &[alert(pid)], &decision)
            .unwrap()
            .incident;
        assert!(state
            .contain_incident(incident.id, "test containment")
            .is_err());
        assert_eq!(state.incident(incident.id).unwrap().status, IncidentStatus::Open);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn doctor_checks_persistence_database_and_sensor_coverage() {
        let (dir, mut state) = test_state("doctor");
        let report = state.doctor_report();
        assert!(report.healthy());
        for expected in [
            "daemon",
            "model",
            "sensor_coverage",
            "database",
            "persistence_write",
            "baseline_write",
            "quarantine",
            "disk_space",
            "cloud",
        ] {
            assert!(
                report.checks.iter().any(|check| check.id == expected),
                "missing doctor check {expected}"
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }
}
