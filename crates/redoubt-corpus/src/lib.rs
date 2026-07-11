//! # redoubt-corpus — Stage 1 of the Redoubt Reasoner
//!
//! Generates the training corpus for our from-scratch on-device reasoning model by **self-distilling
//! from our own heuristic strategist** — no external data, no scraped text, no pretrained anything.
//! See `docs/09-ondevice-model.md` for the full design and `docs/09-ondevice-model-checkpoint.md`
//! for build state.
//!
//! Each example maps an incident *context* to a *target* assessment, both serialized into a compact
//! whitespace-delimited DSL (the language the tiny transformer learns):
//!
//! ```text
//! context:  <bos> INC tech: T1204 T1543 | sev: critical | alerts: 3 | score: 0.9 ASSESS
//! target:   pattern: <slug> | stage: <slug> | obj: <slug> | prio: p1 | conf: 0.9 |
//!           actions: kill_process quarantine_binary remove_persistence <eos>
//! ```
//!
//! The hard reasoning (pattern / stage / objective / priority / confidence) comes from
//! [`redoubt_strategist::Strategist`]; the finite **action codes** are derived here (they define the
//! model's action vocabulary, templated back into English narrative at inference time).

use redoubt_core::{Incident, IncidentStatus, Priority, Severity, StrategicAssessment};
use redoubt_strategist::Strategist;
use serde::{Deserialize, Serialize};

/// One training example: an incident context and the assessment target, plus the concatenated
/// sequence the language model trains on (`context <sep> target`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Example {
    pub context: String,
    pub target: String,
    pub seq: String,
}

/// The complete, fixed action-code vocabulary, in the canonical emission order. Only the codes an
/// incident triggers are emitted, always in this order, so every target is deterministic.
pub const ACTION_CODES: [&str; 9] = [
    "kill_process",
    "quarantine_binary",
    "remove_persistence",
    "rotate_credentials",
    "hunt_accessor",
    "block_c2",
    "isolate_host",
    "snapshot_forensics",
    "add_detection_rule",
];

/// The six independent technique-signal families the strategist reasons over, each with a
/// representative base ATT&CK id. (YARA content-hit is derived by the strategist from T1059+T1027, so
/// it is covered naturally by enumerating subsets rather than being an independent axis.)
const FAMILIES: [&str; 6] = ["T1204", "T1059", "T1553", "T1027", "T1543", "T1552"];

/// Turn a finite English label into a single lowercase token: non-alphanumerics collapse to `_`.
pub fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_us = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us {
            out.push('_');
            prev_us = true;
        }
    }
    out.trim_matches('_').to_string()
}

/// Base ATT&CK ids present in an incident, sub-technique suffix stripped, deduped and sorted.
fn base_techniques(incident: &Incident) -> Vec<String> {
    let mut v: Vec<String> = incident
        .techniques
        .iter()
        .map(|t| t.split('.').next().unwrap_or(t).to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn severity_token(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn priority_token(p: Priority) -> &'static str {
    match p {
        Priority::P1 => "p1",
        Priority::P2 => "p2",
        Priority::P3 => "p3",
        Priority::P4 => "p4",
    }
}

fn alert_bucket(n: u32) -> &'static str {
    match n {
        0 | 1 => "1",
        2 => "2",
        3 => "3",
        4..=6 => "few",
        _ => "many",
    }
}

/// Round a 0..1 value to one decimal, as a stable token (e.g. `0.9`).
fn bucket01(x: f32) -> String {
    let clamped = x.clamp(0.0, 1.0);
    format!("{:.1}", (clamped * 10.0).round() / 10.0)
}

/// Serialize an incident into the model's input context string.
pub fn serialize_context(incident: &Incident) -> String {
    let tech = base_techniques(incident).join(" ");
    format!(
        "<bos> INC tech: {tech} | sev: {sev} | alerts: {alerts} | score: {score} ASSESS",
        sev = severity_token(incident.max_severity),
        alerts = alert_bucket(incident.alert_count),
        score = bucket01(incident.score),
    )
}

/// Derive the finite set of action codes an incident warrants, in canonical order. This defines the
/// model's action vocabulary; the strategist's English recommendations are the human rendering of it.
pub fn action_codes(incident: &Incident) -> Vec<&'static str> {
    let has = |p: &str| incident.techniques.iter().any(|t| t.starts_with(p));
    let staging = has("T1204");
    let download = has("T1059");
    let sig = has("T1553");
    let obf = has("T1027");
    let persist = has("T1543") || has("T1547") || has("T1053");
    let cred = has("T1552");
    let severe = incident.max_severity >= Severity::High || incident.score >= 0.85;

    let mut codes: Vec<&'static str> = Vec::new();
    let push = |c: &'static str, cond: bool, out: &mut Vec<&'static str>| {
        if cond && !out.contains(&c) {
            out.push(c);
        }
    };
    // Emit in ACTION_CODES order by testing each code's trigger condition.
    push("kill_process", staging || download, &mut codes);
    push("quarantine_binary", staging || sig, &mut codes);
    push("remove_persistence", persist, &mut codes);
    push("rotate_credentials", cred, &mut codes);
    push("hunt_accessor", cred, &mut codes);
    push("block_c2", download, &mut codes);
    push("isolate_host", severe && (staging || download || persist), &mut codes);
    push("snapshot_forensics", obf || severe, &mut codes);
    push("add_detection_rule", download && obf, &mut codes);
    // Guarantee at least one action so no target is empty.
    if codes.is_empty() {
        codes.push("snapshot_forensics");
    }
    codes
}

/// Serialize an assessment + action codes into the model's target string.
pub fn serialize_target(a: &StrategicAssessment, codes: &[&str]) -> String {
    format!(
        "pattern: {p} | stage: {st} | obj: {ob} | prio: {pr} | conf: {cf} | actions: {acts} <eos>",
        p = slug(&a.attack_pattern),
        st = slug(&a.killchain_stage),
        ob = slug(&a.objective),
        pr = priority_token(a.priority),
        cf = bucket01(a.confidence),
        acts = codes.join(" "),
    )
}

/// Build a synthetic incident for one point in the enumeration space.
fn make_incident(id: u64, techniques: Vec<String>, sev: Severity, score: f32, alerts: u32) -> Incident {
    Incident {
        id,
        first_ms: 0,
        last_ms: 0,
        subject: format!("/synthetic/incident/{id}"),
        pid: None,
        techniques,
        alert_count: alerts,
        max_severity: sev,
        score,
        rationale: String::new(),
        status: IncidentStatus::Open,
        actions: Vec::new(),
    }
}

/// Generate the full training corpus by enumerating the technique-combination space crossed with
/// severity / score / alert-count, labeling each point with our heuristic strategist.
pub fn generate() -> Vec<Example> {
    let strategist = Strategist::new();
    let severities = [Severity::Low, Severity::Medium, Severity::High, Severity::Critical];
    let scores = [0.5_f32, 0.7, 0.9];
    let alert_counts = [1_u32, 2, 4];

    let mut out = Vec::new();
    let mut id = 0_u64;
    // Every non-empty subset of the six technique families.
    for mask in 1_u32..(1 << FAMILIES.len()) {
        let techniques: Vec<String> = FAMILIES
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, id)| id.to_string())
            .collect();

        for &sev in &severities {
            for &score in &scores {
                for &alerts in &alert_counts {
                    let incident = make_incident(id, techniques.clone(), sev, score, alerts);
                    let assessment = strategist.assess(&incident);
                    let codes = action_codes(&incident);
                    let context = serialize_context(&incident);
                    let target = serialize_target(&assessment, &codes);
                    let seq = format!("{context} {target}");
                    out.push(Example { context, target, seq });
                    id += 1;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_is_a_single_token() {
        assert_eq!(slug("Dropper establishing persistence"), "dropper_establishing_persistence");
        assert_eq!(slug("Execution → Persistence"), "execution_persistence");
        assert!(!slug("anything at all!").contains(' '));
    }

    #[test]
    fn context_and_target_have_the_expected_shape() {
        let inc = make_incident(1, vec!["T1204".into(), "T1543".into()], Severity::Critical, 0.91, 3);
        let ctx = serialize_context(&inc);
        assert!(ctx.starts_with("<bos> INC tech:"));
        assert!(ctx.contains("sev: critical"));
        assert!(ctx.contains("score: 0.9")); // 0.91 buckets to 0.9
        assert!(ctx.ends_with("ASSESS"));

        let a = Strategist::new().assess(&inc);
        let codes = action_codes(&inc);
        let tgt = serialize_target(&a, &codes);
        assert!(tgt.starts_with("pattern:"));
        assert!(tgt.contains("| prio: p"));
        assert!(tgt.ends_with("<eos>"));
    }

    #[test]
    fn action_codes_are_from_the_vocab_and_never_empty() {
        let inc = make_incident(1, vec!["T1552".into()], Severity::High, 0.9, 2);
        let codes = action_codes(&inc);
        assert!(!codes.is_empty());
        assert!(codes.contains(&"rotate_credentials"));
        for c in &codes {
            assert!(ACTION_CODES.contains(c), "unknown action code {c}");
        }
    }

    #[test]
    fn generate_covers_the_space_and_every_target_parses() {
        let data = generate();
        // 63 non-empty family subsets × 4 severities × 3 scores × 3 alert counts.
        assert_eq!(data.len(), 63 * 4 * 3 * 3);
        for ex in &data {
            assert!(ex.context.contains("ASSESS"));
            assert!(ex.seq.starts_with(&ex.context));
            assert!(ex.seq.ends_with(&ex.target));
            // Target must carry every field key and a valid priority.
            for key in ["pattern:", "stage:", "obj:", "prio:", "conf:", "actions:"] {
                assert!(ex.target.contains(key), "missing {key} in {}", ex.target);
            }
            let prio_ok = ["p1", "p2", "p3", "p4"]
                .iter()
                .any(|p| ex.target.contains(&format!("prio: {p} ")));
            assert!(prio_ok, "no valid priority in {}", ex.target);
        }
    }

    #[test]
    fn generation_is_deterministic() {
        assert_eq!(generate(), generate());
    }
}
