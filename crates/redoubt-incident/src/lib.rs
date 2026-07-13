//! # Incident correlation — the specialist's write-up (Phase 3)
//!
//! Individual alerts and decisions are dots; an incident is the line through them. The
//! [`Correlator`] folds every alert and every brain decision about the *same subject* — an
//! executable, or a persistence artifact — into one [`Incident`] that accumulates the MITRE
//! techniques seen, tracks a rising combined score, and carries a plain-language **rationale**: the
//! analyst's note explaining what the correlated behaviour amounts to.
//!
//! This is where a scatter of medium alerts becomes "a dropper establishing persistence" — one
//! story a responder can act on and the Tier-2 strategist (Phase 5) can reason over. When an
//! incident's score crosses the action threshold, [`Correlator::ingest`] reports that a response
//! playbook should run; the daemon applies it under the same guardrails as any autonomous action.

use std::collections::HashMap;

use redoubt_core::{now_ms, Alert, Decision, Event, EventKind, Incident, IncidentStatus, Severity, Verdict};

/// Alerts/decisions about a subject seen within this window fold into the same incident; a longer
/// gap starts a fresh one, so unrelated reuse of a path much later isn't lumped together.
pub const CORRELATION_WINDOW_MS: u64 = 5 * 60 * 1000;

/// Incident score at or above which a response playbook should run (in enforce mode).
pub const PLAYBOOK_THRESHOLD: f32 = 0.85;

/// A running incident plus the bookkeeping the correlator needs but callers don't see.
struct Tracked {
    incident: Incident,
    /// Distinct techniques as a set, kept alongside the sorted vec on the incident.
    technique_set: std::collections::BTreeSet<String>,
    /// Best (highest) brain score seen for the subject — one axis of the incident score.
    peak_decision_score: f32,
}

/// Correlates the event stream into incidents. Holds one open incident per active subject.
#[derive(Default)]
pub struct Correlator {
    open: HashMap<String, Tracked>,
    finished: Vec<Incident>,
    next_id: u64,
}

/// What the daemon should do after an ingest.
pub struct Ingest {
    /// The affected incident's current state (a snapshot clone).
    pub incident: Incident,
    /// True on the transition where the incident first crossed [`PLAYBOOK_THRESHOLD`] while open —
    /// the daemon runs its response playbook exactly once per incident.
    pub trigger_playbook: bool,
}

impl Correlator {
    pub fn new() -> Self {
        Correlator::default()
    }

    /// Rehydrate incidents after a daemon restart without losing open investigations or id order.
    pub fn restore(incidents: Vec<Incident>) -> Self {
        let mut correlator = Correlator::default();
        for incident in incidents {
            correlator.next_id = correlator.next_id.max(incident.id.saturating_add(1));
            if incident.status == IncidentStatus::Open {
                let technique_set = incident.techniques.iter().cloned().collect();
                correlator.open.insert(
                    incident.subject.clone(),
                    Tracked {
                        peak_decision_score: incident.score,
                        technique_set,
                        incident,
                    },
                );
            } else {
                correlator.finished.push(incident);
            }
        }
        correlator
    }

    /// The subject an event concerns: the executable for a process, else the file path.
    fn subject_of(event: &Event) -> Option<String> {
        match &event.kind {
            EventKind::ProcessLaunched(p) => Some(p.exe.clone().unwrap_or_else(|| p.name.clone())),
            EventKind::FileCreated { path } | EventKind::FileModified { path } => Some(path.clone()),
        }
    }

    /// Fold one event's alerts and decision into the incident for its subject, returning the updated
    /// incident and whether a playbook should now run.
    pub fn ingest(&mut self, event: &Event, alerts: &[Alert], decision: &Decision) -> Option<Ingest> {
        let subject = Self::subject_of(event)?;
        let ts = event.ts_ms;

        // Only correlate things that carry signal: at least one alert, or a non-benign decision.
        let noteworthy = !alerts.is_empty() || decision.escalate || decision.verdict == Verdict::Deny;
        if !noteworthy && !self.open.contains_key(&subject) {
            return None;
        }

        // Expire a stale open incident for this subject before folding in.
        if let Some(t) = self.open.get(&subject) {
            if ts.saturating_sub(t.incident.last_ms) > CORRELATION_WINDOW_MS {
                let finished = self.open.remove(&subject).unwrap();
                self.finished.push(finished.incident);
            }
        }

        let was_below = self
            .open
            .get(&subject)
            .map(|t| t.incident.score < PLAYBOOK_THRESHOLD)
            .unwrap_or(true);

        let id = self.next_id;
        let tracked = self.open.entry(subject.clone()).or_insert_with(|| {
            let inc = Incident {
                id,
                first_ms: ts,
                last_ms: ts,
                subject: subject.clone(),
                pid: decision.pid,
                techniques: Vec::new(),
                alert_count: 0,
                max_severity: Severity::Info,
                score: 0.0,
                rationale: String::new(),
                status: IncidentStatus::Open,
                actions: Vec::new(),
            };
            Tracked {
                incident: inc,
                technique_set: Default::default(),
                peak_decision_score: 0.0,
            }
        });
        if tracked.incident.id == id {
            self.next_id += 1; // a fresh incident was created
        }

        // Fold in.
        let inc = &mut tracked.incident;
        inc.last_ms = ts;
        if let Some(pid) = decision.pid {
            inc.pid = Some(pid);
        }
        for a in alerts {
            inc.alert_count += 1;
            if a.severity > inc.max_severity {
                inc.max_severity = a.severity;
            }
            if let Some(m) = &a.mitre {
                tracked.technique_set.insert(m.clone());
            }
        }
        tracked.peak_decision_score = tracked.peak_decision_score.max(decision.score);
        inc.techniques = tracked.technique_set.iter().cloned().collect();

        inc.score = score_incident(tracked.peak_decision_score, inc.max_severity, inc.techniques.len());
        inc.rationale = rationale(inc, decision);

        let crossed = inc.score >= PLAYBOOK_THRESHOLD;
        let trigger_playbook = crossed && was_below && inc.status == IncidentStatus::Open;

        Some(Ingest {
            incident: inc.clone(),
            trigger_playbook,
        })
    }

    /// Mark an incident contained and record the actions taken (called after a playbook runs).
    pub fn mark_contained(&mut self, subject: &str, actions: Vec<String>) -> Option<Incident> {
        if let Some(t) = self.open.get_mut(subject) {
            t.incident.status = IncidentStatus::Contained;
            t.incident.actions.extend(actions);
            return Some(t.incident.clone());
        }
        None
    }

    /// All incidents (open + finished), most recent last, capped at `limit`.
    pub fn recent(&self, limit: usize) -> Vec<Incident> {
        let mut all: Vec<Incident> = self
            .finished
            .iter()
            .cloned()
            .chain(self.open.values().map(|t| t.incident.clone()))
            .collect();
        all.sort_by_key(|i| i.last_ms);
        let take = limit.min(all.len());
        all.split_off(all.len() - take)
    }

    /// Number of incidents currently tracked (open + finished).
    pub fn count(&self) -> usize {
        self.open.len() + self.finished.len()
    }

    pub fn incident(&self, id: u64) -> Option<Incident> {
        self.open
            .values()
            .map(|tracked| &tracked.incident)
            .chain(self.finished.iter())
            .find(|incident| incident.id == id)
            .cloned()
    }

    /// Apply an operator lifecycle transition and preserve the reason in the action history.
    pub fn set_status(
        &mut self,
        id: u64,
        status: IncidentStatus,
        reason: &str,
    ) -> Option<Incident> {
        let open_key = self
            .open
            .iter()
            .find_map(|(subject, tracked)| (tracked.incident.id == id).then(|| subject.clone()));
        if let Some(subject) = open_key {
            let mut tracked = self.open.remove(&subject)?;
            tracked.incident.status = status;
            tracked
                .incident
                .actions
                .push(format!("operator set status to {:?}: {reason}", status).to_lowercase());
            let incident = tracked.incident.clone();
            if status == IncidentStatus::Open {
                self.open.insert(subject, tracked);
            } else {
                self.finished.push(tracked.incident);
            }
            return Some(incident);
        }

        let position = self.finished.iter().position(|incident| incident.id == id)?;
        let mut incident = self.finished.remove(position);
        incident.status = status;
        incident
            .actions
            .push(format!("operator set status to {:?}: {reason}", status).to_lowercase());
        let result = incident.clone();
        if status == IncidentStatus::Open {
            let technique_set = incident.techniques.iter().cloned().collect();
            self.open.insert(
                incident.subject.clone(),
                Tracked {
                    peak_decision_score: incident.score,
                    technique_set,
                    incident,
                },
            );
        } else {
            self.finished.push(incident);
        }
        Some(result)
    }

    /// Attach response details to an incident regardless of its lifecycle bucket.
    pub fn add_actions(&mut self, id: u64, actions: Vec<String>) -> Option<Incident> {
        if let Some(tracked) = self
            .open
            .values_mut()
            .find(|tracked| tracked.incident.id == id)
        {
            tracked.incident.actions.extend(actions);
            return Some(tracked.incident.clone());
        }
        let incident = self.finished.iter_mut().find(|incident| incident.id == id)?;
        incident.actions.extend(actions);
        Some(incident.clone())
    }
}

/// Combine the brain's peak score, the worst alert severity, and how many techniques stacked into a
/// single 0..1 incident score. The **brain's verdict is the dominant driver** — it is the star, and
/// a confident deny is itself strong evidence — while stacked techniques and high-severity alerts
/// push a borderline case over the line. A killchain of several distinct techniques is materially
/// worse than any one alone.
fn score_incident(peak_decision: f32, max_severity: Severity, technique_count: usize) -> f32 {
    let sev = severity_norm(max_severity);
    // Each additional distinct technique past the first adds evidence, saturating.
    let stack_bonus = (technique_count.saturating_sub(1) as f32 * 0.12).min(0.30);
    let combined = (0.70 * peak_decision + 0.20 * sev + stack_bonus).clamp(0.0, 1.0);
    // A high-severity alert is decisive on its own regardless of the brain's score — a tripped
    // honeytoken (Critical) or a tampered signature (High) must surface as a top incident even
    // though such a file event carries no maliciousness score of its own.
    let severity_floor = match max_severity {
        Severity::Critical => 0.90,
        Severity::High => 0.60,
        _ => 0.0,
    };
    combined.max(severity_floor)
}

fn severity_norm(s: Severity) -> f32 {
    match s {
        Severity::Info => 0.0,
        Severity::Low => 0.25,
        Severity::Medium => 0.5,
        Severity::High => 0.8,
        Severity::Critical => 1.0,
    }
}

/// Build the analyst's note from the correlated techniques and the brain's verdict.
fn rationale(inc: &Incident, decision: &Decision) -> String {
    let mut clauses: Vec<String> = Vec::new();
    let t = |id: &str| inc.techniques.iter().any(|x| x == id || x.starts_with(id));

    if t("T1204") {
        clauses.push("was launched from a staging directory".into());
    }
    if t("T1553") {
        clauses.push("has untrusted or invalid code-signing".into());
    }
    if t("T1027") {
        clauses.push("has an obfuscated/random-looking name".into());
    }
    if t("T1059") {
        clauses.push("was spawned in a download-and-run chain".into());
    }
    if t("T1543") {
        clauses.push("established LaunchAgent/Daemon persistence".into());
    }
    if t("T1547") || t("T1053") {
        clauses.push("created scheduled-task or login-item persistence".into());
    }

    let subject = short_subject(&inc.subject);
    let behaviour = if clauses.is_empty() {
        "showed anomalous behaviour".to_string()
    } else if clauses.len() == 1 {
        clauses.remove(0)
    } else {
        let last = clauses.pop().unwrap();
        format!("{}, and {last}", clauses.join(", "))
    };

    let verdict = match decision.verdict {
        Verdict::Deny => format!("The brain denied it (score {:.2}).", decision.score),
        Verdict::Allow if decision.escalate => {
            format!("The brain flagged it for review (score {:.2}).", decision.score)
        }
        Verdict::Allow => format!("The brain currently allows it (score {:.2}).", decision.score),
    };

    let assessment = if inc.techniques.len() >= 3 {
        " The combination is consistent with a dropper establishing a foothold."
    } else {
        ""
    };

    format!("{subject} {behaviour}. {verdict}{assessment}")
}

/// Trim a long path to something readable in a one-line rationale.
fn short_subject(subject: &str) -> String {
    subject
        .rsplit('/')
        .next()
        .map(|base| format!("`{base}`"))
        .unwrap_or_else(|| subject.to_string())
}

/// A convenience timestamp for callers finalising an incident outside an event.
pub fn stamp() -> u64 {
    now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::{DecisionSource, ProcessInfo, SignatureStatus};

    fn proc_event(exe: &str, ts: u64) -> Event {
        let mut e = Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid: 77,
            ppid: 1,
            name: exe.rsplit('/').next().unwrap().into(),
            exe: Some(exe.into()),
            cmd: vec![exe.into()],
            parent_name: None,
            signature: SignatureStatus::Unsigned,
            signer: None,
        }));
        e.ts_ms = ts;
        e
    }

    fn decision(score: f32, verdict: Verdict, ts: u64) -> Decision {
        Decision {
            ts_ms: ts,
            verdict,
            score,
            confidence: 0.5,
            reasons: vec![],
            source: DecisionSource::Model,
            escalate: verdict == Verdict::Allow && score >= 0.45,
            pid: Some(77),
        }
    }

    fn alert(mitre: &str, sev: Severity, ts: u64) -> Alert {
        Alert {
            ts_ms: ts,
            rule_id: "r".into(),
            title: "t".into(),
            severity: sev,
            mitre: Some(mitre.into()),
            detail: "d".into(),
            pid: Some(77),
        }
    }

    #[test]
    fn folds_multiple_techniques_into_one_incident() {
        let mut c = Correlator::new();
        let exe = "/tmp/x9f3ka";
        c.ingest(&proc_event(exe, 100), &[alert("T1204", Severity::Medium, 100)], &decision(0.5, Verdict::Allow, 100));
        let last = c
            .ingest(
                &proc_event(exe, 200),
                &[alert("T1553", Severity::Low, 200), alert("T1027", Severity::Medium, 200)],
                &decision(0.6, Verdict::Allow, 200),
            )
            .unwrap();
        // One incident, three techniques.
        assert_eq!(c.count(), 1);
        assert_eq!(last.incident.techniques.len(), 3);
        assert!(last.incident.rationale.contains("dropper"), "rationale: {}", last.incident.rationale);
    }

    #[test]
    fn score_rises_and_triggers_playbook_once() {
        let mut c = Correlator::new();
        let exe = "/tmp/evil";
        // A high-confidence deny with a high-severity alert should cross the threshold.
        let first = c
            .ingest(
                &proc_event(exe, 10),
                &[alert("T1553", Severity::High, 10), alert("T1204", Severity::Medium, 10)],
                &decision(0.95, Verdict::Deny, 10),
            )
            .unwrap();
        assert!(first.incident.score >= PLAYBOOK_THRESHOLD, "score {}", first.incident.score);
        assert!(first.trigger_playbook, "should trigger on crossing");
        // A subsequent ingest must NOT re-trigger the playbook.
        let again = c
            .ingest(&proc_event(exe, 20), &[alert("T1027", Severity::Medium, 20)], &decision(0.95, Verdict::Deny, 20))
            .unwrap();
        assert!(!again.trigger_playbook, "must not re-trigger");
    }

    #[test]
    fn benign_activity_creates_no_incident() {
        let mut c = Correlator::new();
        let out = c.ingest(&proc_event("/bin/ls", 1), &[], &decision(0.1, Verdict::Allow, 1));
        assert!(out.is_none());
        assert_eq!(c.count(), 0);
    }
}
