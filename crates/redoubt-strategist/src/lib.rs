//! # The Tier-2 strategist — on-device, ours, no cloud LLM
//!
//! When the brain escalates or an incident correlates, the strategist reasons about the *whole*
//! picture the way a senior analyst would: it recognizes the technique combination as a named
//! attack pattern, places it in the kill chain, hypothesizes the attacker's objective, assigns a
//! response priority, and recommends concrete actions plus new detection rules.
//!
//! This is deliberately a **purpose-built reasoning engine we own** — a compact, explainable expert
//! system over Redoubt's own MITRE technique vocabulary — not a call to a paid cloud LLM. It runs
//! fully on-device, for free, and its output is deterministic and auditable. The [`Strategist::assess`]
//! interface is stable, so a small *local* open-source model (candle / a compact GGUF model) can
//! later augment or replace the narrative generation without changing anything downstream.

use redoubt_core::{Incident, Priority, Severity, StrategicAssessment};

/// The strategist. The authoritative reasoning is the rule-based knowledge base; when the on-device
/// model is available it runs on every incident and its independent read is surfaced in the
/// narrative (the rules remain the guaranteed floor).
#[derive(Default)]
pub struct Strategist {
    reasoner: Option<redoubt_reason::Reasoner>,
}

impl Strategist {
    /// Full strategist: rule-based reasoning augmented by the on-device model baked into the binary.
    pub fn new() -> Self {
        Strategist { reasoner: redoubt_reason::Reasoner::load() }
    }

    /// Rule-based only — for contexts where the model must not be in the loop (e.g. generating the
    /// model's own training corpus, so it can never train on its own output).
    pub fn heuristic_only() -> Self {
        Strategist { reasoner: None }
    }

    /// Produce a strategic assessment of a correlated incident.
    pub fn assess(&self, incident: &Incident) -> StrategicAssessment {
        let mut assessment = self.assess_rules(incident);
        if let Some(reasoner) = &self.reasoner {
            if let Some(read) = reasoner.read(incident) {
                assessment.narrative.push_str(&model_note(&read, &assessment));
            }
        }
        assessment
    }

    /// The rule-based assessment — the deterministic, auditable floor.
    fn assess_rules(&self, incident: &Incident) -> StrategicAssessment {
        let t = TechniqueSet::from(incident);
        let pattern = classify_pattern(&t);

        let confidence = assess_confidence(incident, &pattern);
        let priority = assess_priority(incident, &pattern);

        StrategicAssessment {
            incident_id: incident.id,
            attack_pattern: pattern.name.to_string(),
            killchain_stage: pattern.stage.to_string(),
            objective: pattern.objective.to_string(),
            priority,
            confidence,
            narrative: narrative(incident, &pattern, priority),
            recommended_actions: recommendations(incident, &pattern),
            proposed_rules: proposed_rules(&t),
        }
    }
}

/// The narrative appendix reporting the on-device model's independent read of the incident.
fn model_note(read: &redoubt_reason::ModelRead, rules: &StrategicAssessment) -> String {
    let concurs = read.priority == rules.priority
        && redoubt_reason::dsl::slug(&read.attack_pattern)
            == redoubt_reason::dsl::slug(&rules.attack_pattern);
    format!(
        " · On-device reasoner (trained-from-scratch model) reads this as \"{}\" ({}), priority {}, \
         confidence {:.1} — {}.",
        read.attack_pattern,
        read.killchain_stage,
        priority_label(read.priority),
        read.confidence,
        if concurs { "concurs with the rule-based read" } else { "an independent read worth checking" },
    )
}

/// A compact view of which techniques an incident involves — the strategist's reasoning input.
struct TechniqueSet {
    staging_exec: bool,   // T1204
    download_run: bool,   // T1059
    untrusted_sig: bool,  // T1553
    obfuscated: bool,     // T1027
    persistence: bool,    // T1543 / T1547 / T1053
    cred_access: bool,    // T1552 — a decoy credential file (honeytoken) was tampered with
    yara_hit: bool,       // any yara_* content match surfaced as T1059/T1027 with a yara rule
}

impl TechniqueSet {
    fn from(incident: &Incident) -> Self {
        let has = |p: &str| incident.techniques.iter().any(|x| x.starts_with(p));
        TechniqueSet {
            staging_exec: has("T1204"),
            download_run: has("T1059"),
            untrusted_sig: has("T1553"),
            obfuscated: has("T1027"),
            persistence: has("T1543") || has("T1547") || has("T1053"),
            cred_access: has("T1552"),
            // The correlator only carries technique ids; a yara content hit lands as T1059/T1027.
            // We infer "content match" weakly from obfuscation + download markers together.
            yara_hit: has("T1059") && has("T1027"),
        }
    }
}

/// A recognized attack pattern.
struct Pattern {
    name: &'static str,
    stage: &'static str,
    objective: &'static str,
    /// Base severity of the pattern itself, before incident-specific adjustment.
    base: Priority,
}

/// Match the technique combination to the most specific attack pattern it fits.
fn classify_pattern(t: &TechniqueSet) -> Pattern {
    // A tripped honeytoken is the single highest-confidence signal we have: nothing legitimate ever
    // touches the bait, so this is by construction a real credential-access event. It leads the
    // ordering — even alongside a foothold, "your credentials were reached" is the headline that
    // changes the response (rotate secrets, hunt the accessor), so it is what we surface.
    if t.cred_access {
        return Pattern {
            name: "Credential access — honeytoken tripped",
            stage: "Credential Access",
            objective: "Harvest stored credentials (keys/tokens) for lateral movement or exfiltration",
            base: Priority::P1,
        };
    }
    // Most specific first: a dropper that also persists is the classic foothold killchain.
    if (t.staging_exec || t.untrusted_sig) && t.persistence {
        return Pattern {
            name: "Dropper establishing persistence",
            stage: "Execution → Persistence",
            objective: "Gain a durable foothold that survives reboot/logout",
            base: Priority::P1,
        };
    }
    if t.download_run && (t.untrusted_sig || t.staging_exec) {
        return Pattern {
            name: "Download-and-run payload",
            stage: "Initial Access → Execution",
            objective: "Fetch and execute attacker-controlled code on the host",
            base: Priority::P2,
        };
    }
    if t.staging_exec && t.untrusted_sig && t.obfuscated {
        return Pattern {
            name: "Obfuscated dropped payload",
            stage: "Execution / Defense Evasion",
            objective: "Run an unsigned, disguised binary while evading trust controls",
            base: Priority::P2,
        };
    }
    if t.persistence {
        return Pattern {
            name: "Persistence mechanism installed",
            stage: "Persistence",
            objective: "Maintain access via an autostart/scheduled mechanism",
            base: Priority::P2,
        };
    }
    if t.untrusted_sig {
        return Pattern {
            name: "Untrusted-code execution",
            stage: "Execution / Defense Evasion",
            objective: "Execute code without a verifiable signer",
            base: Priority::P3,
        };
    }
    Pattern {
        name: "Anomalous activity",
        stage: "Uncategorized",
        objective: "Unclear — behaviour diverges from the host baseline",
        base: Priority::P4,
    }
}

/// Confidence rises with corroborating techniques and the incident's own score.
fn assess_confidence(incident: &Incident, pattern: &Pattern) -> f32 {
    let technique_support = (incident.techniques.len() as f32 * 0.15).min(0.45);
    let base = match pattern.base {
        Priority::P1 => 0.5,
        Priority::P2 => 0.4,
        Priority::P3 => 0.3,
        Priority::P4 => 0.15,
    };
    let conf = (base + technique_support + 0.2 * incident.score).clamp(0.0, 1.0);
    // A honeytoken trip is high-confidence by construction — the bait exists only to be a tripwire —
    // so floor it well above what one lone technique would otherwise score.
    if pattern.stage == "Credential Access" {
        conf.max(0.9)
    } else {
        conf
    }
}

/// Priority escalates the pattern's base when the incident is high-scoring or high-severity.
fn assess_priority(incident: &Incident, pattern: &Pattern) -> Priority {
    let mut p = pattern.base;
    if incident.score >= 0.85 || incident.max_severity >= Severity::High {
        p = escalate(p);
    }
    if incident.techniques.len() >= 3 {
        p = escalate(p);
    }
    p
}

fn escalate(p: Priority) -> Priority {
    match p {
        Priority::P4 => Priority::P3,
        Priority::P3 => Priority::P2,
        Priority::P2 => Priority::P1,
        Priority::P1 => Priority::P1,
    }
}

/// The specialist write-up: what this is, why it matters, and what it's likely trying to do.
fn narrative(incident: &Incident, pattern: &Pattern, priority: Priority) -> String {
    let subject = incident
        .subject
        .rsplit('/')
        .next()
        .map(|s| format!("`{s}`"))
        .unwrap_or_else(|| incident.subject.clone());
    let techs = if incident.techniques.is_empty() {
        "no mapped techniques".to_string()
    } else {
        incident.techniques.join(", ")
    };
    format!(
        "{prio}: {subject} matches the pattern \"{pat}\" ({stage}). Observed techniques: {techs}. \
         Likely objective — {obj}. The incident scored {score:.2} at {sev:?} severity across \
         {alerts} alert(s); {conf}.",
        prio = priority_label(priority),
        pat = pattern.name,
        stage = pattern.stage,
        obj = pattern.objective.to_lowercase(),
        score = incident.score,
        sev = incident.max_severity,
        alerts = incident.alert_count,
        conf = if incident.status == redoubt_core::IncidentStatus::Contained {
            "it has already been contained by an autonomous playbook"
        } else {
            "it is still open"
        },
    )
}

/// Concrete recommended actions, tailored to the pattern and whether it was already contained.
fn recommendations(incident: &Incident, pattern: &Pattern) -> Vec<String> {
    let already_contained = incident.status == redoubt_core::IncidentStatus::Contained;
    let mut recs = Vec::new();

    // A honeytoken incident has no payload to quarantine — the "subject" is a decoy credential file
    // we planted. Recommending "quarantine the executable" there is nonsense; the real response is to
    // treat matching secrets as burned and to hunt down whatever reached the bait.
    if pattern.stage == "Credential Access" {
        recs.push(
            "Treat any real credentials resembling the touched decoy as compromised — rotate/revoke \
             them now (cloud keys, SSH keys, API tokens, DB passwords)."
                .to_string(),
        );
        recs.push(
            "Hunt the accessor: with ESF file-access events (Phase 1) this binds to the responsible \
             pid; until then, review process and network activity around the alert timestamp."
                .to_string(),
        );
        if let Some(pid) = incident.pid {
            recs.push(format!("Terminate the process linked to the touch (pid {pid})."));
        }
        recs.push(
            "Preserve the decoy and its directory as-is for forensics — do NOT delete the bait."
                .to_string(),
        );
        return recs;
    }

    if !already_contained {
        if let Some(pid) = incident.pid {
            recs.push(format!("Terminate the offending process (pid {pid})."));
        }
        recs.push(format!("Quarantine the executable ({}).", incident.subject));
    } else {
        recs.push("Verify the autonomous containment held; confirm the process is gone.".to_string());
    }

    if pattern.name.contains("persistence") || pattern.name.contains("Persistence") {
        recs.push("Enumerate and remove the persistence artifact (LaunchAgent/Daemon plist, cron, login item).".to_string());
        recs.push("Audit for additional autostart entries created around the same time.".to_string());
    }
    if pattern.name.contains("Download") || pattern.name.contains("download") {
        recs.push("Identify the source URL/parent process and block the network destination.".to_string());
    }
    recs.push("Preserve the quarantined binary and process lineage for analysis.".to_string());
    recs
}

/// Detection ideas the incident suggests adding — the strategist proposing new rules.
fn proposed_rules(t: &TechniqueSet) -> Vec<String> {
    let mut rules = Vec::new();
    if t.staging_exec && t.persistence {
        rules.push("Correlate staging-dir execution with a persistence write by the same lineage within 60s as a single high-severity rule.".to_string());
    }
    if t.untrusted_sig {
        rules.push("Raise severity for unsigned binaries that also open credential-store paths (needs ESF file-access events).".to_string());
    }
    if t.cred_access {
        rules.push("Once ESF file-access events land (Phase 1), bind each honeytoken touch to the accessing pid and auto-escalate that process to P1 — a read of the bait is as damning as a write.".to_string());
    }
    if t.obfuscated {
        rules.push("Add an entropy check on the executable's on-disk bytes, not just its name.".to_string());
    }
    if t.yara_hit {
        rules.push("Promote the matching YARA family to an auto-quarantine trigger on first sight.".to_string());
    }
    rules
}

fn priority_label(p: Priority) -> &'static str {
    match p {
        Priority::P1 => "P1 (act now)",
        Priority::P2 => "P2 (investigate promptly)",
        Priority::P3 => "P3 (review when able)",
        Priority::P4 => "P4 (informational)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::IncidentStatus;

    fn incident(techniques: &[&str], score: f32, sev: Severity, status: IncidentStatus) -> Incident {
        Incident {
            id: 7,
            first_ms: 1,
            last_ms: 2,
            subject: "/tmp/kQ7zLmB2".into(),
            pid: Some(4242),
            techniques: techniques.iter().map(|s| s.to_string()).collect(),
            alert_count: techniques.len() as u32,
            max_severity: sev,
            score,
            rationale: "r".into(),
            status,
            actions: vec![],
        }
    }

    #[test]
    fn dropper_with_persistence_is_p1_foothold() {
        let inc = incident(&["T1204", "T1553", "T1543.001"], 0.95, Severity::High, IncidentStatus::Open);
        let a = Strategist::new().assess(&inc);
        assert_eq!(a.priority, Priority::P1);
        assert!(a.attack_pattern.contains("persistence"));
        assert!(a.recommended_actions.iter().any(|r| r.contains("persistence")));
        assert!(!a.proposed_rules.is_empty());
    }

    #[test]
    fn lone_unsigned_is_lower_priority() {
        let inc = incident(&["T1553"], 0.5, Severity::Low, IncidentStatus::Open);
        let a = Strategist::new().assess(&inc);
        assert!(a.priority >= Priority::P2, "priority was {:?}", a.priority);
        assert!(a.attack_pattern.contains("Untrusted"));
    }

    #[test]
    fn honeytoken_is_p1_credential_access_with_rotation_guidance() {
        // A file-only honeytoken incident: no pid, Critical, scored at the severity floor.
        let mut inc = incident(&["T1552"], 0.90, Severity::Critical, IncidentStatus::Open);
        inc.pid = None;
        inc.subject = "/Users/x/.redoubt/decoys/aws_credentials".into();
        let a = Strategist::new().assess(&inc);

        assert_eq!(a.priority, Priority::P1);
        assert!(a.attack_pattern.contains("Credential access"), "pattern was {}", a.attack_pattern);
        assert_eq!(a.killchain_stage, "Credential Access");
        assert!(a.confidence >= 0.9, "confidence was {}", a.confidence);
        // Must advise rotating secrets, and must NOT tell the analyst to quarantine the decoy file.
        assert!(a.recommended_actions.iter().any(|r| r.contains("rotate") || r.contains("revoke")));
        assert!(
            !a.recommended_actions.iter().any(|r| r.contains("Quarantine the executable")),
            "should not recommend quarantining a decoy credential file"
        );
    }

    #[test]
    fn contained_incident_recommends_verification_not_rekill() {
        let inc = incident(&["T1204", "T1553", "T1027"], 1.0, Severity::Medium, IncidentStatus::Contained);
        let a = Strategist::new().assess(&inc);
        assert!(a.recommended_actions.iter().any(|r| r.contains("containment") || r.contains("gone")));
        assert!(a.narrative.contains("contained"));
    }
}
