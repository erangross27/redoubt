//! # The Decision Brain — Redoubt's star.
//!
//! Everything else in Redoubt is plumbing that feeds this crate. The brain takes an [`Event`],
//! turns it into a [`Features`] vector (enriched by what it has learned about *this* host),
//! and returns a [`Decision`]: the allow/deny verdict, a maliciousness score, confidence, and
//! human-readable reasons.
//!
//! Phase 0 ships a **rules + adaptive-baseline** brain — no trained model yet, but genuinely
//! adaptive: it maintains a persistent [`HostBaseline`] of what is normal here, so a program's
//! score falls as the host gets used to it, and rare/anomalous behaviour stands out. Because the
//! baseline diverges per endpoint, an attacker cannot pre-compute the decision boundary — the
//! adaptivity is the point (the "doubt" in Redoubt).
//!
//! Later phases slot a self-trained model (loaded via `tract`, Phase 2b) and a cloud strategist
//! (Tier 2) into the same [`Decision`] contract without changing anyone downstream.

use std::collections::HashMap;
use std::path::Path;

use redoubt_core::{
    now_ms, Decision, DecisionSource, Event, EventKind, Features, Policy, ProcessInfo, Verdict,
};
use serde::{Deserialize, Serialize};

pub mod features;
pub mod model;

pub use model::LinearModel;

/// Score at or above which the brain would **deny** (block) the action.
pub const DENY_THRESHOLD: f32 = 0.80;
/// Score at or above which the brain escalates an uncertain case to the Tier-2 strategist.
pub const ESCALATE_THRESHOLD: f32 = 0.45;
/// How many launches the baseline needs before the brain reports full confidence.
pub const CONFIDENCE_SATURATION: f32 = 500.0;

/// What the brain has learned about *this* host — the online, adaptive part.
///
/// It is deliberately tiny and serializable so it persists across restarts and keeps getting
/// smarter. Each observation nudges it toward the host's normal; anything far from that normal
/// scores as anomalous.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostBaseline {
    /// Total process launches observed — drives confidence ("still learning" vs "settled in").
    pub total_launches: u64,
    /// How many times each executable path has been seen. Rarity = 1 / (1 + count).
    pub path_counts: HashMap<String, u64>,
    /// Launches per hour-of-day (UTC bucket) — cheap time-of-day context.
    pub hour_histogram: [u64; 24],
}

impl HostBaseline {
    /// How rare this executable path is on this host: 1.0 on first sight, →0 as it recurs.
    pub fn path_rarity(&self, path: &str) -> f32 {
        let count = *self.path_counts.get(path).unwrap_or(&0);
        1.0 / (1.0 + count as f32)
    }

    /// Record a launch into the baseline (the online-learning step).
    pub fn observe_launch(&mut self, path: &str, hour: usize) {
        *self.path_counts.entry(path.to_string()).or_insert(0) += 1;
        self.total_launches = self.total_launches.saturating_add(1);
        if hour < 24 {
            self.hour_histogram[hour] = self.hour_histogram[hour].saturating_add(1);
        }
    }

    /// Confidence in [0.05, 1.0] — grows with evidence, never fully zero.
    pub fn confidence(&self) -> f32 {
        (self.total_launches as f32 / CONFIDENCE_SATURATION).clamp(0.05, 1.0)
    }

    /// Load a persisted baseline, or a fresh one if the file is missing/unreadable.
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Persist the baseline so learning survives restarts.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        std::fs::write(path, bytes)
    }
}

/// The Decision Brain. Owns the policy, the adaptive host baseline, and (optionally) the trained
/// model, and produces the allow/deny [`Decision`] for every event.
///
/// The model is optional on purpose: with one loaded, its learned score replaces the hand-tuned
/// heuristic anomaly signal (`source` becomes [`DecisionSource::Model`]); without one, the brain
/// falls back to the rules-plus-heuristic engine. Either way the rule signals remain an
/// explainable floor and the adaptive features stay in play.
pub struct Brain {
    policy: Policy,
    baseline: HostBaseline,
    model: Option<LinearModel>,
}

impl Brain {
    /// Build a brain from a policy and a (possibly pre-learned) baseline, with no model loaded.
    pub fn new(policy: Policy, baseline: HostBaseline) -> Self {
        Brain { policy, baseline, model: None }
    }

    /// Attach the trained model (builder style): `Brain::new(p, b).with_model(LinearModel::embedded())`.
    pub fn with_model(mut self, model: LinearModel) -> Self {
        self.model = Some(model);
        self
    }

    /// Swap (or clear) the active model at runtime, e.g. after a model update is pushed.
    pub fn set_model(&mut self, model: Option<LinearModel>) {
        self.model = model;
    }

    /// The id of the active model, if any (for `redoubtctl status`).
    pub fn model_id(&self) -> Option<&str> {
        self.model.as_ref().map(|m| m.id.as_str())
    }

    /// Convenience: default policy and an empty baseline, no model.
    pub fn with_defaults() -> Self {
        Brain::new(Policy::default(), HostBaseline::default())
    }

    /// Read-only access to what the brain has learned (for `redoubtctl status`, persistence).
    pub fn baseline(&self) -> &HostBaseline {
        &self.baseline
    }

    /// The active policy (for a `GetPolicy` command from the control plane).
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Swap the active policy (e.g. after a `SetPolicy` command from the control plane).
    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
    }

    /// The centre of Redoubt: score an event, decide allow/deny, and learn from it.
    ///
    /// Extraction reads the current baseline (so a first-seen binary looks rare *now*); the
    /// decision is made; then the event is folded into the baseline so the host keeps adapting.
    pub fn assess(&mut self, event: &Event) -> Decision {
        let features = features::extract(event, &self.policy, &self.baseline);
        let decision = self.decide(event, &features);
        self.learn(event);
        decision
    }

    /// Fold an event into the host baseline. Public so a caller can trust-weight what learns
    /// (Phase 2b hardens this against baseline-poisoning attacks).
    pub fn learn(&mut self, event: &Event) {
        if let EventKind::ProcessLaunched(p) = &event.kind {
            let exe = exe_path(p);
            let hour = ((event.ts_ms / 3_600_000) % 24) as usize;
            self.baseline.observe_launch(&exe, hour);
        }
    }

    /// Fuse rules (Tier 0) with the adaptive baseline anomaly score into a verdict.
    fn decide(&self, event: &Event, f: &Features) -> Decision {
        let mut reasons: Vec<String> = Vec::new();

        // Tier 0 — deterministic, explainable rule signals.
        let mut rule = 0.0f32;
        if f.from_suspicious_dir > 0.5 {
            rule += 0.45;
            reasons.push("executable launched from a suspicious directory (/tmp, ~/Downloads)".into());
        }
        if f.parent_is_downloader > 0.5 {
            rule += 0.40;
            reasons.push("spawned by a downloader/interpreter — classic `curl … | sh` pattern".into());
        }
        if f.is_persistence_write > 0.5 {
            rule += 0.50;
            reasons.push("writes a persistence location (LaunchAgents/Daemons plist)".into());
        }
        if f.unsigned_or_unknown > 0.5 {
            rule += 0.15;
            reasons.push("binary is unsigned or of unknown provenance".into());
        }
        let rule = rule.min(1.0);

        // Descriptive adaptive reasons — these explain the feature inputs and are worth surfacing
        // whichever scorer runs. Trusted (system/app) provenance damps novelty: such binaries are
        // expected to appear, so only genuinely out-of-place programs read as anomalous.
        let trusted = f.unsigned_or_unknown < 0.5;
        if !trusted && f.path_rarity > 0.8 && self.baseline.total_launches > 0 {
            reasons.push(format!(
                "rarely seen on this host (rarity {:.2}) — anomalous vs. the learned baseline",
                f.path_rarity
            ));
        }
        if f.name_entropy > 0.5 {
            reasons.push(format!(
                "high-entropy process name ({:.2}) — often a random/dropped payload",
                f.name_entropy
            ));
        }

        // The scorer component. With a trained model loaded, its learned probability replaces the
        // hand-tuned heuristic — the model is the star. Without one, fall back to the heuristic
        // anomaly signal so the brain still works out of the box.
        let (component, source) = match &self.model {
            Some(model) => {
                let ms = model.score(f);
                reasons.push(format!("trained model {} scored {:.2}", model.id, ms));
                (ms, DecisionSource::Model)
            }
            None => {
                let mut anomaly = (0.75 * f.path_rarity + 0.25 * f.name_entropy).clamp(0.0, 1.0);
                if trusted {
                    anomaly *= 0.4;
                }
                (anomaly, DecisionSource::Fused)
            }
        };

        // Noisy-OR fusion: the rules floor and the scorer combine toward 1.0, so a couple of strong
        // indicators (e.g. unsigned + launched from /tmp) push past the deny threshold even when no
        // single one is decisive. A quiet, fully-learned host stays near 0. The rules floor means
        // the model can never talk a known-bad pattern *down* below what the rules already assert.
        let score = (1.0 - (1.0 - rule) * (1.0 - component)).clamp(0.0, 1.0);
        let confidence = self.baseline.confidence();
        let verdict = if score >= DENY_THRESHOLD {
            Verdict::Deny
        } else {
            Verdict::Allow
        };
        let escalate = (ESCALATE_THRESHOLD..DENY_THRESHOLD).contains(&score);

        if reasons.is_empty() {
            reasons.push("no strong signals; consistent with the host baseline".into());
        }

        Decision {
            ts_ms: now_ms(),
            verdict,
            score,
            confidence,
            reasons,
            source,
            escalate,
            pid: event.pid(),
        }
    }
}

/// Best-effort executable identity for a process: its path, falling back to its name.
pub(crate) fn exe_path(p: &ProcessInfo) -> String {
    p.exe.clone().unwrap_or_else(|| p.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::EventKind;

    fn launch(name: &str, exe: &str, parent: Option<&str>) -> Event {
        Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid: 1234,
            ppid: 1,
            name: name.into(),
            exe: Some(exe.into()),
            cmd: vec![exe.into()],
            parent_name: parent.map(|s| s.into()),
        }))
    }

    #[test]
    fn denies_unsigned_binary_from_tmp() {
        let mut brain = Brain::with_defaults();
        let d = brain.assess(&launch("x", "/tmp/x", None));
        assert_eq!(d.verdict, Verdict::Deny);
        assert!(d.score >= DENY_THRESHOLD, "score was {}", d.score);
    }

    #[test]
    fn benign_system_binary_is_allowed_and_score_falls_as_host_learns() {
        let mut brain = Brain::with_defaults();
        let first = brain.assess(&launch("bash", "/bin/bash", None)).score;
        // Run it many more times; the baseline should treat it as normal.
        let mut last = first;
        for _ in 0..50 {
            last = brain.assess(&launch("bash", "/bin/bash", None)).score;
        }
        assert!(last <= first, "score should not rise as the host learns");
        assert_eq!(
            brain.assess(&launch("bash", "/bin/bash", None)).verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn model_path_denies_unsigned_from_tmp_and_marks_source() {
        let mut brain = Brain::with_defaults().with_model(LinearModel::embedded());
        let d = brain.assess(&launch("x9f3ka", "/tmp/x9f3ka", None));
        assert_eq!(d.verdict, Verdict::Deny);
        assert!(d.score >= DENY_THRESHOLD, "score was {}", d.score);
        assert_eq!(d.source, DecisionSource::Model);
        assert!(
            d.reasons.iter().any(|r| r.contains("trained model")),
            "expected a model reason, got {:?}",
            d.reasons
        );
    }

    #[test]
    fn model_path_allows_trusted_system_binary() {
        let mut brain = Brain::with_defaults().with_model(LinearModel::embedded());
        let d = brain.assess(&launch("bash", "/bin/bash", None));
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn baseline_round_trips_through_disk() {
        let mut base = HostBaseline::default();
        base.observe_launch("/bin/ls", 9);
        let f = tempfile::NamedTempFile::new().unwrap();
        base.save(f.path()).unwrap();
        let loaded = HostBaseline::load(f.path());
        assert_eq!(loaded.total_launches, 1);
        assert!(loaded.path_rarity("/bin/ls") < 1.0);
    }
}
