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
//! Later phases slot a self-trained model (loaded via `tract`, Phase 2b) and an on-device strategist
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

/// Anti-spam cooldown: a given path is folded into the baseline at most once per this window.
/// Defeats brute-force poisoning — an attacker cannot accelerate normalization by launching the
/// same binary thousands of times in a tight loop; it now takes wall-clock time, not raw volume.
pub const LEARN_COOLDOWN_MS: u64 = 5_000;

/// Sliding window over which a burst of suspicious, never-before-seen binaries reads as a
/// coordinated probing / polymorphic campaign — the fingerprint of an autonomous attacker mutating
/// its payload every attempt to slip past per-path defenses.
pub const CAMPAIGN_WINDOW_MS: u64 = 8_000;
/// Distinct suspicious-novel launches within the window at which campaign pressure begins to ramp.
pub const CAMPAIGN_MIN: usize = 3;

/// What the baseline remembers about one executable path.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathStat {
    /// Trust-weighted observation count. Benign launches add ~1.0; suspicious ones add almost
    /// nothing, so a flagged binary can never quietly normalize itself. Rarity = 1 / (1 + weight).
    pub weight: f64,
    /// Wall-clock ms of the last launch folded in — enforces [`LEARN_COOLDOWN_MS`].
    pub last_learned_ms: u64,
    /// Launches ignored by the cooldown. A high value on a still-rare path is itself a
    /// poisoning tell (rapid repeated launches of something not yet trusted).
    pub suppressed: u64,
}

/// What the brain has learned about *this* host — the online, adaptive part.
///
/// It is deliberately tiny and serializable so it persists across restarts and keeps getting
/// smarter. Each observation nudges it toward the host's normal; anything far from that normal
/// scores as anomalous. Learning is *trust-weighted* and *rate-limited* so the adaptivity that
/// makes Redoubt unpredictable cannot itself be turned into an attack (see docs/03-threat-model.md).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostBaseline {
    /// Total launches actually folded in — drives confidence ("still learning" vs "settled in").
    pub total_launches: u64,
    /// Per-path trust-weighted statistics. Rarity = 1 / (1 + weight).
    pub paths: HashMap<String, PathStat>,
    /// Launches per hour-of-day (UTC bucket) — cheap time-of-day context.
    pub hour_histogram: [u64; 24],
}

impl HostBaseline {
    /// How rare this executable path is on this host: 1.0 on first sight, →0 as it recurs.
    pub fn path_rarity(&self, path: &str) -> f32 {
        let weight = self.paths.get(path).map(|s| s.weight).unwrap_or(0.0);
        (1.0 / (1.0 + weight)) as f32
    }

    /// How many launches of `path` the cooldown has suppressed — a rapid-familiarization tell.
    pub fn suppressed_launches(&self, path: &str) -> u64 {
        self.paths.get(path).map(|s| s.suppressed).unwrap_or(0)
    }

    /// Treat an operator-confirmed benign path as familiar without creating a global allow rule.
    pub fn mark_trusted(&mut self, path: &str) {
        let stat = self.paths.entry(path.to_string()).or_default();
        stat.weight = stat.weight.max(100.0);
        stat.last_learned_ms = now_ms().max(1);
    }

    /// Forget an operator-confirmed malicious path so it remains maximally rare in future scoring.
    pub fn forget_path(&mut self, path: &str) {
        self.paths.remove(path);
    }

    /// Fold a launch into the baseline with a trust `weight` in `[0, 1]`, at time `now_ms`.
    ///
    /// Returns `true` if it was learned, `false` if the per-path cooldown suppressed it. Trust
    /// weighting and rate limiting together are the poisoning defense: a suspicious launch barely
    /// moves the weight even once, and no path can be advanced faster than once per cooldown.
    pub fn observe_launch(&mut self, path: &str, hour: usize, weight: f64, now_ms: u64) -> bool {
        let stat = self.paths.entry(path.to_string()).or_default();

        // First sight (last_learned_ms == 0) always learns; afterwards enforce the cooldown.
        if stat.last_learned_ms != 0 && now_ms.saturating_sub(stat.last_learned_ms) < LEARN_COOLDOWN_MS {
            stat.suppressed = stat.suppressed.saturating_add(1);
            return false;
        }

        stat.weight += weight.clamp(0.0, 1.0);
        stat.last_learned_ms = now_ms.max(1); // keep 1 as the "seen" sentinel even at ts 0
        self.total_launches = self.total_launches.saturating_add(1);
        if hour < 24 {
            self.hour_histogram[hour] = self.hour_histogram[hour].saturating_add(1);
        }
        true
    }

    /// Confidence in [0.05, 1.0] — grows with evidence, never fully zero.
    pub fn confidence(&self) -> f32 {
        (self.total_launches as f32 / CONFIDENCE_SATURATION).clamp(0.05, 1.0)
    }

    /// Load a persisted baseline, or a fresh one if the file is missing/unreadable.
    pub fn load(path: &Path) -> Self {
        Self::load_checked(path).unwrap_or_default()
    }

    /// Load a baseline while distinguishing first run from corruption. Daemon startup uses this
    /// fail-closed form so a damaged file cannot silently erase learned operator state.
    pub fn load_checked(path: &Path) -> std::io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(std::io::Error::other(format!(
                    "baseline path is not a regular file: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error),
        }
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(std::io::Error::other)
    }

    /// Persist the baseline atomically and owner-only so a crash cannot leave partial JSON.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;

        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(std::io::Error::other(format!(
                    "refusing to replace non-regular baseline path: {}",
                    path.display()
                )));
            }
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("baseline.json");
        let temporary = path.with_file_name(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            now_ms()
        ));
        let result = (|| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            }
            if let Some(dir) = path.parent() {
                if let Ok(directory) = std::fs::File::open(dir) {
                    let _ = directory.sync_all();
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }
}

/// The base score and explanation for one event, before the host-wide campaign signal is layered on.
struct Core {
    base: f32,
    reasons: Vec<String>,
    source: DecisionSource,
    /// A suspicious, never-before-seen binary — the atom of a probing/polymorphic campaign.
    novel_untrusted: bool,
}

/// Host-wide probing detector: tracks recent suspicious-novel launches and yields a decaying
/// "heightened alert" pressure. This is the defense against a *polymorphic* attacker that renames
/// its payload every attempt — each attempt looks path-fresh, so the per-path poison tell never
/// accumulates, but the *rate of novel suspicious launches* still betrays the campaign, and no
/// amount of renaming lowers it.
///
/// Honest limit (free / no entitlement): a developer machine that compiles and runs many fresh
/// unsigned binaries in a burst can also raise this. It contributes *graduated* suspicion, not a
/// hard block, and decays in seconds; the clean discriminator (build-tool vs. orphan/downloaded
/// parent lineage) needs ESF process events — Phase 1.
#[derive(Debug, Clone, Default)]
struct ThreatMonitor {
    recent: std::collections::VecDeque<u64>,
    /// Decaying heightened-alert level in `[0, 0.6]`.
    level: f32,
    last_ts: u64,
}

impl ThreatMonitor {
    /// Note a suspicious-novel launch at `ts`.
    fn record(&mut self, ts: u64) {
        self.recent.push_back(ts);
        self.prune(ts);
    }

    fn prune(&mut self, now: u64) {
        while let Some(&front) = self.recent.front() {
            if now.saturating_sub(front) > CAMPAIGN_WINDOW_MS {
                self.recent.pop_front();
            } else {
                break;
            }
        }
    }

    /// The current campaign pressure in `[0, 0.6]` and a human explanation when it is active.
    /// Ratchets up with a burst and decays with a ~30 s half-life, so a detected campaign keeps the
    /// boundary tight for a short while even between probes.
    fn pressure(&mut self, now: u64) -> (f32, Option<String>) {
        self.prune(now);
        let n = self.recent.len();
        let burst = if n >= CAMPAIGN_MIN {
            (((n - (CAMPAIGN_MIN - 1)) as f32) * 0.2).min(0.6)
        } else {
            0.0
        };
        let dt = now.saturating_sub(self.last_ts);
        let decay = 0.5f32.powf(dt as f32 / 30_000.0);
        self.level = (self.level * decay).max(burst);
        self.last_ts = now;
        if self.level <= 0.001 {
            return (0.0, None);
        }
        let reason = format!(
            "{n} suspicious never-before-seen binaries within {}s — coordinated/polymorphic probing \
             (heightened alert {:.2})",
            CAMPAIGN_WINDOW_MS / 1000,
            self.level
        );
        (self.level, Some(reason))
    }
}

/// The Decision Brain. Owns the policy, the adaptive host baseline, and (optionally) the trained
/// model, and produces the allow/deny [`Decision`] for every event.
///
/// The model is optional on purpose: with one loaded, its learned score replaces the hand-tuned
/// heuristic anomaly signal (`source` becomes [`DecisionSource::Model`]); without one, the brain
/// falls back to the rules-plus-heuristic engine. Either way the rule signals remain an
/// explainable floor and the adaptive features stay in play.
#[derive(Clone)]
pub struct Brain {
    policy: Policy,
    baseline: HostBaseline,
    model: Option<LinearModel>,
    threat: ThreatMonitor,
    baseline_frozen: bool,
}

impl Brain {
    /// Build a brain from a policy and a (possibly pre-learned) baseline, with no model loaded.
    pub fn new(policy: Policy, baseline: HostBaseline) -> Self {
        Brain {
            policy,
            baseline,
            model: None,
            threat: ThreatMonitor::default(),
            baseline_frozen: false,
        }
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

    pub fn baseline_frozen(&self) -> bool {
        self.baseline_frozen
    }

    pub fn set_baseline_frozen(&mut self, frozen: bool) {
        self.baseline_frozen = frozen;
    }

    pub fn reset_baseline(&mut self) {
        self.baseline = HostBaseline::default();
        self.threat = ThreatMonitor::default();
    }

    pub fn mark_path_benign(&mut self, path: &str) {
        self.baseline.mark_trusted(path);
    }

    pub fn mark_path_malicious(&mut self, path: &str) {
        self.baseline.forget_path(path);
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
        let core = self.score_core(event, &features);

        // Host-wide probing signal. A single stealthy payload (unsigned, in an ordinary directory,
        // plainly named) can score just under the deny line — and an autonomous attacker will find
        // that gap, then *mutate its payload every attempt* to dodge the per-path poison tell. The
        // tell it cannot dodge is the novelty itself: many never-before-seen suspicious binaries in
        // seconds is a campaign, however each one is named. We fold that host-wide pressure in here;
        // it decays once the probing stops.
        if core.novel_untrusted && core.base >= ESCALATE_THRESHOLD {
            self.threat.record(event.ts_ms);
        }
        let (campaign_pressure, campaign_reason) = self.threat.pressure(event.ts_ms);

        let mut reasons = core.reasons;
        if let Some(r) = campaign_reason {
            reasons.push(r);
        }
        let score = (1.0 - (1.0 - core.base) * (1.0 - campaign_pressure)).clamp(0.0, 1.0);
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

        let decision = Decision {
            ts_ms: now_ms(),
            verdict,
            score,
            confidence,
            reasons,
            source: core.source,
            escalate,
            pid: event.pid(),
        };
        // Learn *after* deciding, weighted by how benign the final score was — so the brain never
        // teaches itself that something it just flagged is normal.
        if !self.baseline_frozen {
            self.learn(event, decision.score);
        }
        decision
    }

    /// Fold an event into the host baseline, trust-weighted by the decision `score` it produced.
    ///
    /// This is the poisoning-hardened online-learning step. A benign launch (`score` below the
    /// escalate band) counts at full weight; a suspicious one is discounted toward a small floor,
    /// so an attacker running a flagged binary quietly and often cannot erode its own anomaly
    /// signal. The per-path cooldown in [`HostBaseline::observe_launch`] adds a second wall: volume
    /// alone can't accelerate normalization. Kept public so a future sensor can feed labeled
    /// telemetry with its own trust weighting.
    pub fn learn(&mut self, event: &Event, score: f32) {
        if let EventKind::ProcessLaunched(p) = &event.kind {
            let exe = exe_path(p);
            let hour = ((event.ts_ms / 3_600_000) % 24) as usize;
            self.baseline
                .observe_launch(&exe, hour, trust_weight(score), event.ts_ms);
        }
    }

    /// Fuse rules (Tier 0), the scorer, and the per-path anti-poisoning signal into a *base* score
    /// and its explanation. The host-wide campaign signal is layered on in [`Brain::assess`].
    fn score_core(&self, event: &Event, f: &Features) -> Core {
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

        // Rapid-familiarization tell: a path that is still rare yet being launched in a tight loop
        // is the fingerprint of a poisoning attempt (trying to spam its way to "normal"). The
        // cooldown already refuses to learn from the flood; here we turn the flood into a *rising*
        // suspicion signal, so the attack backfires instead of merely failing.
        let mut poison_signal = 0.0f32;
        if let Some(exe) = event_exe(event) {
            let suppressed = self.baseline.suppressed_launches(&exe);
            if suppressed >= 3 && f.path_rarity > 0.5 {
                poison_signal = 0.35;
                reasons.push(format!(
                    "rapid repeated launches of a still-unfamiliar binary ({suppressed} suppressed) \
                     — looks like an attempt to normalize it (baseline-poisoning)"
                ));
            }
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

        // Noisy-OR fusion: the rules floor, the scorer, and the anti-poisoning signal combine
        // toward 1.0, so a couple of strong indicators (e.g. unsigned + launched from /tmp) push
        // past the deny threshold even when no single one is decisive. A quiet, fully-learned host
        // stays near 0. The rules floor means the model can never talk a known-bad pattern *down*
        // below what the rules already assert. The host-wide campaign term is layered on in `assess`.
        let base =
            (1.0 - (1.0 - rule) * (1.0 - component) * (1.0 - poison_signal)).clamp(0.0, 1.0);

        // A suspicious, never-before-seen binary is the atom of a probing/polymorphic campaign.
        let novel_untrusted = f.unsigned_or_unknown > 0.5 && f.path_rarity > 0.8;

        Core {
            base,
            reasons,
            source,
            novel_untrusted,
        }
    }
}

/// Best-effort executable identity for a process: its path, falling back to its name.
pub(crate) fn exe_path(p: &ProcessInfo) -> String {
    p.exe.clone().unwrap_or_else(|| p.name.clone())
}

/// The executable identity an event concerns, for process launches (else `None`).
fn event_exe(event: &Event) -> Option<String> {
    match &event.kind {
        EventKind::ProcessLaunched(p) => Some(exe_path(p)),
        _ => None,
    }
}

/// Trust weight for folding a launch into "normal", from the decision score it produced.
///
/// Below the escalate band a launch looks benign and counts fully (`1.0`); across the escalate
/// band it ramps down; at or above the deny threshold it contributes only a small floor (`0.05`),
/// so the brain never appreciably learns that something it flagged is normal. This is the core of
/// the poisoning defense — the very suspicion an attacker wants to erase is what blocks the erasure.
pub fn trust_weight(score: f32) -> f64 {
    let w = if score < ESCALATE_THRESHOLD {
        1.0
    } else if score >= DENY_THRESHOLD {
        0.05
    } else {
        let t = (score - ESCALATE_THRESHOLD) / (DENY_THRESHOLD - ESCALATE_THRESHOLD);
        1.0 - 0.95 * t
    };
    w as f64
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
            signature: redoubt_core::SignatureStatus::Unknown,
            signer: None,
        }))
    }

    /// A launch at an explicit timestamp, so tests can space observations past the learn cooldown.
    fn launch_at(name: &str, exe: &str, ts_ms: u64) -> Event {
        let mut e = launch(name, exe, None);
        e.ts_ms = ts_ms;
        e
    }

    /// A path inside a directory the *default policy for the running OS* treats as a suspicious
    /// staging area, so `from_suspicious_dir` fires on macOS, Linux and Windows alike. The dirs
    /// differ per OS (`/tmp` on Unix, `%USERPROFILE%\Downloads` on Windows), so a hardcoded
    /// `/tmp/...` path silently scores 0 on Windows — this keeps the test honest everywhere.
    fn suspicious_exe(name: &str) -> String {
        let dir = Policy::default()
            .suspicious_dirs
            .into_iter()
            .next()
            .expect("default policy always lists at least one suspicious dir");
        let sep = if dir.contains('\\') { '\\' } else { '/' };
        format!("{dir}{sep}{name}")
    }

    /// A stealthy probe: unsigned, in an *ordinary* directory, plainly named, and unique per `i`
    /// (polymorphic — a different path every attempt). Individually it scores under the deny line.
    fn stealth_probe(i: u32, ts_ms: u64) -> Event {
        let mut e = Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid: 1000 + i as i32,
            ppid: 1,
            name: format!("helper{i}"),
            exe: Some(format!("/opt/app/helper{i}")),
            cmd: vec![],
            parent_name: None,
            signature: redoubt_core::SignatureStatus::Unsigned,
            signer: None,
        }));
        e.ts_ms = ts_ms;
        e
    }

    #[test]
    fn denies_unsigned_binary_from_tmp() {
        let mut brain = Brain::with_defaults();
        let d = brain.assess(&launch("x", &suspicious_exe("x"), None));
        assert_eq!(d.verdict, Verdict::Deny);
        assert!(d.score >= DENY_THRESHOLD, "score was {}", d.score);
    }

    #[test]
    fn benign_system_binary_is_allowed_and_score_falls_as_host_learns() {
        let mut brain = Brain::with_defaults();
        let first = brain.assess(&launch_at("bash", "/bin/bash", 0)).score;
        // Run it many more times, spaced past the learn cooldown so each observation counts; the
        // baseline should increasingly treat it as normal.
        let mut last = first;
        for i in 1..=50 {
            let ts = i * (LEARN_COOLDOWN_MS + 1);
            last = brain.assess(&launch_at("bash", "/bin/bash", ts)).score;
        }
        assert!(last <= first, "score should not rise as the host learns");
        assert_eq!(
            brain
                .assess(&launch_at("bash", "/bin/bash", 60 * (LEARN_COOLDOWN_MS + 1)))
                .verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn model_path_denies_unsigned_from_tmp_and_marks_source() {
        let mut brain = Brain::with_defaults().with_model(LinearModel::embedded());
        let d = brain.assess(&launch("x9f3ka", &suspicious_exe("x9f3ka"), None));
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
        assert!(base.observe_launch("/bin/ls", 9, 1.0, 1_000));
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("baseline.json");
        base.save(&path).unwrap();
        let loaded = HostBaseline::load_checked(&path).unwrap();
        assert_eq!(loaded.total_launches, 1);
        assert!(loaded.path_rarity("/bin/ls") < 1.0);
    }

    #[test]
    fn corrupt_baseline_is_reported_instead_of_silently_reset() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("baseline.json");
        std::fs::write(&path, b"partial json").unwrap();
        assert!(HostBaseline::load_checked(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn persisted_baseline_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("baseline.json");
        HostBaseline::default().save(&path).unwrap();
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
    }

    #[test]
    fn trust_weight_discounts_suspicious_launches() {
        assert!((trust_weight(0.0) - 1.0).abs() < 1e-6); // clearly benign → full weight
        assert!((trust_weight(0.90) - 0.05).abs() < 1e-6); // denied → negligible weight
        let mid = trust_weight((ESCALATE_THRESHOLD + DENY_THRESHOLD) / 2.0);
        assert!(mid > 0.05 && mid < 1.0, "escalate-band weight should ramp: {mid}");
    }

    #[test]
    fn cooldown_rate_limits_learning_per_path() {
        let mut base = HostBaseline::default();
        assert!(base.observe_launch("/tmp/x", 0, 1.0, 1_000)); // first sight learns
        assert!(!base.observe_launch("/tmp/x", 0, 1.0, 1_500)); // within cooldown → suppressed
        assert!(!base.observe_launch("/tmp/x", 0, 1.0, 2_000)); // still within → suppressed
        assert!(base.observe_launch("/tmp/x", 0, 1.0, 1_000 + LEARN_COOLDOWN_MS + 1)); // past → learns
        assert_eq!(base.total_launches, 2, "only two observations should have counted");
        assert_eq!(base.suppressed_launches("/tmp/x"), 2);
    }

    /// The headline property: an attacker who runs a flagged binary quietly and often cannot
    /// normalize it. After a burst of repeated launches it must still be denied.
    #[test]
    fn poisoning_cannot_normalize_a_flagged_binary() {
        let mut brain = Brain::with_defaults().with_model(LinearModel::embedded());
        let mut last = None;
        // 200 launches of the same unsigned staging-dir payload, spaced past the cooldown (so
        // learning is *not* the thing stopping it) — trust weighting keeps each contribution tiny.
        let exe = suspicious_exe("x9f3ka");
        for i in 0..200 {
            let ts = i * (LEARN_COOLDOWN_MS + 1);
            last = Some(brain.assess(&launch_at("x9f3ka", &exe, ts)));
        }
        let d = last.unwrap();
        assert_eq!(d.verdict, Verdict::Deny, "flagged binary was normalized (score {})", d.score);
        assert!(d.score >= DENY_THRESHOLD, "score eroded to {}", d.score);
    }

    /// The AI-agent headline: a *polymorphic* attacker that renames its payload every attempt —
    /// each a fresh unsigned binary in an ordinary directory, individually *under* the deny line —
    /// is still caught, because the host-wide campaign detector keys on the novelty rate, which
    /// renaming cannot lower.
    #[test]
    fn polymorphic_probing_campaign_is_caught() {
        let mut brain = Brain::with_defaults().with_model(LinearModel::embedded());
        // A lone stealthy probe scores under the deny threshold — it would be allowed on its own.
        let single = brain.assess(&stealth_probe(0, 0));
        assert_eq!(
            single.verdict,
            Verdict::Allow,
            "a lone stealthy probe should score under deny (score {})",
            single.score
        );
        // The agent now fires a burst of *distinct* fresh payloads within the campaign window.
        let mut denied = 0;
        for i in 1..=6 {
            let d = brain.assess(&stealth_probe(i, (i as u64) * 500));
            if d.verdict == Verdict::Deny {
                denied += 1;
            }
        }
        assert!(
            denied >= 2,
            "campaign detector should deny the tail of a polymorphic burst (denied {denied}/6)"
        );
    }

    /// Brute-force spamming (many launches inside the cooldown) should *raise* suspicion via the
    /// rapid-familiarization tell, not lower it.
    #[test]
    fn rapid_relaunch_raises_suspicion() {
        // Use the heuristic brain (no model) so the anti-poisoning signal is the visible driver.
        let mut brain = Brain::with_defaults();
        // A signed-but-unknown, high-entropy binary in a non-suspicious dir: rare, mild on its own.
        let exe = "/opt/vendor/x9f3kaQ7zL";
        let baseline_score = brain.assess(&launch_at("x9f3kaQ7zL", exe, 0)).score;
        // Hammer it inside the cooldown window (same ts) → suppressed launches accumulate.
        let mut d = None;
        for _ in 0..6 {
            d = Some(brain.assess(&launch_at("x9f3kaQ7zL", exe, 10)));
        }
        let flooded = d.unwrap();
        assert!(
            flooded.reasons.iter().any(|r| r.contains("baseline-poisoning")),
            "expected a poisoning tell, got {:?}",
            flooded.reasons
        );
        assert!(
            flooded.score > baseline_score,
            "spamming should raise suspicion: {} !> {}",
            flooded.score,
            baseline_score
        );
    }
}
