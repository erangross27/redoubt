//! Stage 5 — the runtime reasoner: the trained-from-scratch model, its vocabulary, and its config
//! **baked into the binary** (`include_bytes!` / `include_str!`). Given an [`Incident`] it greedily
//! generates a structured read of the situation, fully on-device, in milliseconds.
//!
//! The model is advisory today: [`redoubt_strategist`] runs it on every incident and surfaces its
//! independent read alongside the authoritative rule-based assessment (the guaranteed floor). As the
//! corpus grows beyond the bootstrap heuristic, the model can be promoted to the primary path behind
//! the same interface.

use redoubt_core::{Incident, Priority};

use crate::dsl;
use crate::model::{Config, Model};
use crate::tokenizer::Vocab;

const WEIGHTS: &[u8] = include_bytes!("../models/reasoner.bin");
const CONFIG_JSON: &str = include_str!("../models/reasoner.json");
const VOCAB_JSON: &str = include_str!("../models/vocab.json");

/// The model's structured read of an incident — its own opinion, parsed from generated tokens.
#[derive(Debug, Clone)]
pub struct ModelRead {
    pub attack_pattern: String,
    pub killchain_stage: String,
    pub objective: String,
    pub priority: Priority,
    pub confidence: f32,
    pub actions: Vec<String>,
}

/// The on-device reasoner: baked-in weights + vocabulary.
pub struct Reasoner {
    model: Model,
    vocab: Vocab,
}

impl Reasoner {
    /// Load the reasoner from the weights baked into the binary. Returns `None` if the baked assets
    /// are somehow inconsistent (a build invariant — in practice this always succeeds), so callers
    /// degrade gracefully to the rule-based path.
    pub fn load() -> Option<Self> {
        let config: Config = serde_json::from_str(CONFIG_JSON).ok()?;
        if WEIGHTS.len() != config.num_params() * 4 {
            return None;
        }
        let vocab = Vocab::from_json(VOCAB_JSON).ok()?;
        Some(Reasoner { model: Model::from_bytes(config, WEIGHTS), vocab })
    }

    /// Run the model on an incident and parse its structured read. `None` if generation is
    /// grammar-invalid (missing a field or an unparseable priority).
    pub fn read(&self, incident: &Incident) -> Option<ModelRead> {
        let ctx = dsl::serialize_context(incident);
        let mut seq: Vec<usize> = self.vocab.encode(&ctx).into_iter().map(|i| i as usize).collect();
        let eos = self.vocab.id("<eos>") as usize;

        // Greedy decode the assessment.
        let start = seq.len();
        while seq.len() < self.model.config.block_size {
            let logits = self.model.forward_last(&seq);
            let next = argmax(&logits);
            if next == eos {
                break;
            }
            seq.push(next);
        }
        let gen_ids: Vec<u32> = seq[start..].iter().map(|&i| i as u32).collect();
        let text = self.vocab.decode(&gen_ids);
        parse_read(&text)
    }
}

fn argmax(v: &[f32]) -> usize {
    let mut best = 0;
    for (i, &x) in v.iter().enumerate() {
        if x > v[best] {
            best = i;
        }
    }
    best
}

/// Human sentence for each action code the model emits.
fn action_sentence(code: &str) -> Option<&'static str> {
    Some(match code {
        "kill_process" => "Kill the offending process",
        "quarantine_binary" => "Quarantine the binary",
        "remove_persistence" => "Remove the persistence entry",
        "rotate_credentials" => "Rotate the exposed credentials",
        "hunt_accessor" => "Hunt the process that accessed the bait",
        "block_c2" => "Block the suspected C2 endpoint",
        "isolate_host" => "Isolate the host from the network",
        "snapshot_forensics" => "Snapshot forensic state for review",
        "add_detection_rule" => "Add a detection rule from this pattern",
        _ => return None,
    })
}

/// Turn a slug token back into a readable phrase (`dropper_persistence` → `Dropper persistence`).
fn unslug(s: &str) -> String {
    let spaced = s.replace('_', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => spaced,
    }
}

/// Extract the value following ` key ` in a ` | `-delimited field string.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.split('|').find_map(|seg| seg.trim().strip_prefix(key).map(str::trim))
}

fn parse_read(text: &str) -> Option<ModelRead> {
    let pattern = field(text, "pattern:")?;
    let stage = field(text, "stage:")?;
    let obj = field(text, "obj:")?;
    let prio = dsl::parse_priority(field(text, "prio:")?)?;
    let conf: f32 = field(text, "conf:")?.parse().ok()?;
    let actions: Vec<String> = field(text, "actions:")?
        .split_whitespace()
        .filter_map(|c| action_sentence(c).map(String::from))
        .collect();
    Some(ModelRead {
        attack_pattern: unslug(pattern),
        killchain_stage: unslug(stage),
        objective: unslug(obj),
        priority: prio,
        confidence: conf,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::{IncidentStatus, Severity};

    fn incident(techs: &[&str], sev: Severity, score: f32) -> Incident {
        Incident {
            id: 1,
            first_ms: 0,
            last_ms: 0,
            subject: "/tmp/x".into(),
            pid: None,
            techniques: techs.iter().map(|s| s.to_string()).collect(),
            alert_count: 2,
            max_severity: sev,
            score,
            rationale: String::new(),
            status: IncidentStatus::Open,
            actions: Vec::new(),
        }
    }

    #[test]
    fn reasoner_loads_from_baked_weights() {
        assert!(Reasoner::load().is_some(), "baked model failed to load");
    }

    #[test]
    fn reasoner_reads_a_honeytoken_incident() {
        let r = Reasoner::load().unwrap();
        let read = r.read(&incident(&["T1552"], Severity::High, 0.9)).expect("valid generation");
        // The model was trained to recognize a tripped honeytoken as a P1 credential-access event.
        assert_eq!(read.priority, Priority::P1);
        assert!(
            read.attack_pattern.to_lowercase().contains("credential"),
            "pattern was {}",
            read.attack_pattern
        );
        assert!(read.actions.iter().any(|a| a.to_lowercase().contains("rotate")));
    }

    #[test]
    fn reasoner_reads_a_persistence_incident_in_vocab() {
        let r = Reasoner::load().unwrap();
        // T1547 folds to the persistence family the model knows.
        let read = r.read(&incident(&["T1204", "T1547.001"], Severity::Critical, 0.92)).unwrap();
        assert!(read.priority <= Priority::P2);
        assert!(!read.actions.is_empty());
    }
}
