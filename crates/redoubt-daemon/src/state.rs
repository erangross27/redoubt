//! Shared daemon state: the brain plus the bookkeeping the command socket reports on.
//!
//! One [`DaemonState`] lives behind a mutex. The event loop calls [`DaemonState::assess`] for
//! every observation; the socket handlers read counters and the decision ring. Centralising it
//! here keeps `main.rs` to pure wiring.

use std::collections::VecDeque;
use std::path::PathBuf;

use redoubt_brain::Brain;
use redoubt_core::{now_ms, Alert, Decision, Event, Incident, Policy, Verdict};
use redoubt_core::StrategicAssessment;
use redoubt_incident::{Correlator, Ingest};
use redoubt_ipc::{StatusReport, PROTOCOL_VERSION};
use redoubt_strategist::Strategist;
use tracing::warn;

/// How many recent decisions to retain for `redoubtctl decisions`.
const RING_CAPACITY: usize = 500;
/// How many recent MITRE alerts to retain for `redoubtctl alerts`.
const ALERT_CAPACITY: usize = 500;

pub struct DaemonState {
    brain: Brain,
    baseline_path: PathBuf,
    decisions: VecDeque<Decision>,
    alerts: VecDeque<Alert>,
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
}

impl DaemonState {
    pub fn new(brain: Brain, baseline_path: PathBuf) -> Self {
        DaemonState {
            brain,
            baseline_path,
            decisions: VecDeque::with_capacity(RING_CAPACITY),
            alerts: VecDeque::with_capacity(ALERT_CAPACITY),
            correlator: Correlator::new(),
            strategist: Strategist::new(),
            started_ms: now_ms(),
            events_seen: 0,
            denies: 0,
            escalations: 0,
            alerts_raised: 0,
            auto_kills: 0,
            unsaved: 0,
        }
    }

    /// Record that the brain autonomously terminated a process.
    pub fn record_auto_kill(&mut self) {
        self.auto_kills = self.auto_kills.saturating_add(1);
    }

    /// Store technique-tagged alerts from the detection engine (newest kept, oldest evicted).
    pub fn record_alerts(&mut self, new: Vec<Alert>) {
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
        self.correlator.ingest(event, alerts, decision)
    }

    /// Record that a playbook contained an incident about `subject`.
    pub fn mark_contained(&mut self, subject: &str, actions: Vec<String>) {
        self.correlator.mark_contained(subject, actions);
    }

    /// The most recent `limit` incidents, oldest first.
    pub fn recent_incidents(&self, limit: usize) -> Vec<Incident> {
        self.correlator.recent(limit)
    }

    /// The strategist's on-device assessment of one incident by id, if it exists.
    pub fn assess_incident(&self, incident_id: u64) -> Option<StrategicAssessment> {
        self.correlator
            .recent(usize::MAX)
            .into_iter()
            .find(|i| i.id == incident_id)
            .map(|i| self.strategist.assess(&i))
    }

    /// Run one event through the brain, record the decision, and update counters.
    pub fn assess(&mut self, event: &Event) -> Decision {
        let decision = self.brain.assess(event);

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
    pub fn set_policy(&mut self, policy: Policy) {
        self.brain.set_policy(policy);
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
            enforcement: format!("{:?}", self.brain.policy().enforcement).to_lowercase(),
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
