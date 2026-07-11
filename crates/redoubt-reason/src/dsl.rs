//! The Reasoner's serialization DSL — the single source of truth for how an [`Incident`] becomes the
//! model's input string. Both the Stage-1 corpus generator and the runtime reasoner call
//! [`serialize_context`], so training and inference can never drift.
//!
//! Example: `<bos> INC tech: T1204 T1543 | sev: critical | alerts: 3 | score: 0.9 ASSESS`

use redoubt_core::{Incident, Priority, Severity};

/// Turn a finite English label into a single lowercase token (non-alphanumerics collapse to `_`).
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

/// Map an ATT&CK id (with or without a sub-technique) to the model's technique-family representative,
/// or `None` if it is outside the vocabulary the model was trained on. This keeps runtime input
/// in-vocabulary: the three persistence techniques all fold to `T1543`, sub-ids are stripped.
pub fn family_of(technique: &str) -> Option<&'static str> {
    match technique.split('.').next().unwrap_or(technique) {
        "T1204" => Some("T1204"),
        "T1059" => Some("T1059"),
        "T1553" => Some("T1553"),
        "T1027" => Some("T1027"),
        "T1543" | "T1547" | "T1053" => Some("T1543"),
        "T1552" => Some("T1552"),
        _ => None,
    }
}

pub fn severity_token(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn priority_token(p: Priority) -> &'static str {
    match p {
        Priority::P1 => "p1",
        Priority::P2 => "p2",
        Priority::P3 => "p3",
        Priority::P4 => "p4",
    }
}

/// Parse a priority token (`p1`..`p4`) back to a [`Priority`].
pub fn parse_priority(tok: &str) -> Option<Priority> {
    match tok {
        "p1" => Some(Priority::P1),
        "p2" => Some(Priority::P2),
        "p3" => Some(Priority::P3),
        "p4" => Some(Priority::P4),
        _ => None,
    }
}

pub fn alert_bucket(n: u32) -> &'static str {
    match n {
        0 | 1 => "1",
        2 => "2",
        3 => "3",
        4..=6 => "few",
        _ => "many",
    }
}

/// Round a 0..1 value to one decimal, as a stable token (e.g. `0.9`).
pub fn bucket01(x: f32) -> String {
    let clamped = x.clamp(0.0, 1.0);
    format!("{:.1}", (clamped * 10.0).round() / 10.0)
}

/// Serialize an incident into the model's input context string (ends with the `ASSESS` marker).
pub fn serialize_context(incident: &Incident) -> String {
    let mut techs: Vec<&'static str> = Vec::new();
    for t in &incident.techniques {
        if let Some(f) = family_of(t) {
            if !techs.contains(&f) {
                techs.push(f);
            }
        }
    }
    techs.sort_unstable();
    format!(
        "<bos> INC tech: {tech} | sev: {sev} | alerts: {alerts} | score: {score} ASSESS",
        tech = techs.join(" "),
        sev = severity_token(incident.max_severity),
        alerts = alert_bucket(incident.alert_count),
        score = bucket01(incident.score),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_is_single_token() {
        assert_eq!(slug("Execution → Persistence"), "execution_persistence");
        assert!(!slug("anything at all!").contains(' '));
    }

    #[test]
    fn persistence_family_folds_to_representative() {
        assert_eq!(family_of("T1547.001"), Some("T1543"));
        assert_eq!(family_of("T1053"), Some("T1543"));
        assert_eq!(family_of("T1204"), Some("T1204"));
        assert_eq!(family_of("T9999"), None);
    }

    #[test]
    fn priority_round_trips() {
        for p in [Priority::P1, Priority::P2, Priority::P3, Priority::P4] {
            assert_eq!(parse_priority(priority_token(p)), Some(p));
        }
    }
}
