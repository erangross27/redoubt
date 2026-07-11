//! Shared domain types for Redoubt.
//!
//! Everything here is transport-agnostic and sensor-agnostic. The Phase-0 polling
//! sensor and the Phase-1 Endpoint Security sensor both emit [`Event`]s; the detection
//! engine turns them into [`Alert`]s; the IPC/cloud layers serialize these types over
//! the wire. Keeping the vocabulary in one crate is what lets a web console later speak
//! the exact same language as the local CLI.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch. Used as a lightweight timestamp everywhere so we
/// avoid a heavy datetime dependency in the hot path.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The current user's home directory, cross-platform: `$HOME` on Unix, `%USERPROFILE%` on Windows.
/// Falls back to a sensible default so callers never panic on a missing environment.
pub fn home_dir() -> std::path::PathBuf {
    let raw = if cfg!(windows) {
        std::env::var("USERPROFILE")
    } else {
        std::env::var("HOME")
    };
    std::path::PathBuf::from(raw.unwrap_or_else(|_| {
        if cfg!(windows) {
            "C:\\Users\\Default".to_string()
        } else {
            "/tmp".to_string()
        }
    }))
}

/// Severity of an alert, ordered from least to most urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// A coarse numeric weight, handy for future incident scoring (Phase 3).
    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 1,
            Severity::Low => 10,
            Severity::Medium => 30,
            Severity::High => 60,
            Severity::Critical => 100,
        }
    }
}

/// Code-signature status of an executable, as determined by real verification (Phase 2 enrichment
/// via `codesign`), rather than the Phase-0 path heuristic. `Unknown` means we have not (or could
/// not) check it, so callers fall back to the path proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Not yet verified — fall back to the path heuristic.
    #[default]
    Unknown,
    /// Signed by Apple (a platform binary).
    Apple,
    /// Signed and valid, by a non-Apple developer.
    SignedValid,
    /// Has a signature that failed verification (tampered / broken).
    SignedInvalid,
    /// No code signature at all (or only ad-hoc). The classic dropped-payload shape.
    Unsigned,
}

impl SignatureStatus {
    /// Whether this status should read as "unsigned or untrusted provenance" for the brain's
    /// `unsigned_or_unknown` feature. `Unknown` returns `None` so the caller keeps the path proxy.
    pub fn is_untrusted(self) -> Option<bool> {
        match self {
            SignatureStatus::Unknown => None,
            SignatureStatus::Apple | SignatureStatus::SignedValid => Some(false),
            SignatureStatus::SignedInvalid | SignatureStatus::Unsigned => Some(true),
        }
    }
}

/// A snapshot of a process at the moment we observed it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: i32,
    pub ppid: i32,
    pub name: String,
    /// Absolute path to the executable, if we could resolve it.
    pub exe: Option<String>,
    /// Full argv, best effort.
    pub cmd: Vec<String>,
    /// Name of the parent process, if known — cheap lineage for rules like
    /// "downloader spawned a shell".
    pub parent_name: Option<String>,
    /// Real code-signature status, filled by Phase-2 enrichment before the brain sees the event.
    #[serde(default)]
    pub signature: SignatureStatus,
}

/// What kind of thing happened on the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    ProcessLaunched(ProcessInfo),
    FileCreated { path: String },
    FileModified { path: String },
}

/// A single security-relevant observation, timestamped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts_ms: u64,
    pub kind: EventKind,
}

impl Event {
    pub fn new(kind: EventKind) -> Self {
        Event { ts_ms: now_ms(), kind }
    }

    /// The pid this event is about, when it has one. Lets the responder act ("kill it").
    pub fn pid(&self) -> Option<i32> {
        match &self.kind {
            EventKind::ProcessLaunched(p) => Some(p.pid),
            _ => None,
        }
    }
}

/// A detection result: something the engine judged worth surfacing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub ts_ms: u64,
    /// Stable rule identifier, e.g. `exec_from_suspicious_dir`.
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    /// MITRE ATT&CK technique id, e.g. `T1543.001`.
    pub mitre: Option<String>,
    /// Human-readable explanation — the "analyst's note".
    pub detail: String,
    /// The process this alert concerns, so a responder can act on it.
    pub pid: Option<i32>,
}

/// Verdict returned for a real-time authorization event (Phase 1 ESF `AUTH` events).
/// Defined now so the type vocabulary is stable before we can enforce it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
}

/// Response priority assigned by the strategist, P1 (act now) … P4 (note).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// P1 — act now: an active, high-confidence compromise.
    P1,
    /// P2 — investigate promptly.
    P2,
    /// P3 — review when able.
    P3,
    /// P4 — informational.
    P4,
}

/// The Tier-2 strategist's assessment of an incident — the deeper, forward-looking read that goes
/// beyond the incident's own rationale. Produced **on-device** by a model we own (today a
/// purpose-built reasoning engine; later, optionally, a small local LLM behind the same shape).
/// Never a paid cloud API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategicAssessment {
    pub incident_id: u64,
    /// A named attack pattern the technique combination matches, e.g. "Dropper establishing persistence".
    pub attack_pattern: String,
    /// Where this sits in the kill chain, e.g. "Execution → Persistence".
    pub killchain_stage: String,
    /// The hypothesized attacker objective.
    pub objective: String,
    pub priority: Priority,
    /// 0..1 confidence in this reading.
    pub confidence: f32,
    /// The specialist write-up — richer than the incident's own one-line rationale.
    pub narrative: String,
    /// Concrete response actions the analyst (or an operator) should consider.
    pub recommended_actions: Vec<String>,
    /// Forward-looking detection ideas this incident suggests adding.
    pub proposed_rules: Vec<String>,
}

/// Where an incident stands in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IncidentStatus {
    /// Active — still accumulating evidence, not yet acted on.
    #[default]
    Open,
    /// A response playbook ran (killed / quarantined).
    Contained,
    /// Judged benign / acknowledged; no action.
    Dismissed,
}

/// A correlated incident — the "specialist write-up". Individual alerts and decisions are folded by
/// the subject they concern (an executable, or a persistence artifact) into one story with a
/// combined score, the set of MITRE techniques observed, a human-readable rationale, and a record
/// of what was done. This is the unit a responder acts on and the Tier-2 strategist reasons over.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: u64,
    pub first_ms: u64,
    pub last_ms: u64,
    /// The subject the incident is about — an executable path or a persistence artifact path.
    pub subject: String,
    /// The most recent pid observed for the subject, so a responder can act.
    pub pid: Option<i32>,
    /// Distinct MITRE technique ids seen, sorted.
    pub techniques: Vec<String>,
    /// How many alerts have folded into this incident.
    pub alert_count: u32,
    /// The highest single-alert severity seen.
    pub max_severity: Severity,
    /// 0..1 incident-level score — rises as techniques stack and the brain's verdicts harden.
    pub score: f32,
    /// The analyst's note: a plain-language explanation of the correlated behaviour.
    pub rationale: String,
    pub status: IncidentStatus,
    /// Response actions taken, e.g. "killed pid 42", "quarantined /tmp/x".
    pub actions: Vec<String>,
}

/// How the brain is allowed to act on its own verdicts.
///
/// Phase 0 has no Endpoint Security `AUTH` path, so it cannot *block* an exec before it happens.
/// But the responder's `kill(2)` needs no entitlement, so in [`EnforcementMode::Enforce`] the brain
/// can autonomously terminate a process it confidently denies — a real, local, free detect-and-kill
/// defense (the north star of "decide and act"), just reactive rather than pre-exec.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementMode {
    /// Observe and decide, but never act automatically. The safe default.
    #[default]
    Monitor,
    /// Autonomously kill a process on a confident `Deny` (subject to guardrails).
    Enforce,
}

/// Default auto-kill score gate: only very confident denials trigger an autonomous kill.
fn default_auto_kill_score() -> f32 {
    0.90
}

/// Process names the brain must never auto-kill, regardless of verdict — killing any of these
/// would harm the system or Redoubt itself. Covers all three OSes so a policy is safe wherever it
/// runs (e.g. terminating `lsass.exe`/`csrss.exe` would bugcheck Windows).
fn default_protected_names() -> Vec<String> {
    [
        // Redoubt itself
        "redoubtd",
        "redoubtctl",
        "redoubtd.exe",
        "redoubtctl.exe",
        // macOS
        "launchd",
        "kernel_task",
        "WindowServer",
        "loginwindow",
        "logind",
        // Linux
        "systemd",
        "init",
        "dbus-daemon",
        "NetworkManager",
        // Windows — killing these is an instant bugcheck / logout
        "System",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Runtime configuration for the engine. Serializable so it can be fetched/pushed by a
/// controller (local CLI now, cloud later) with `GetPolicy` / `SetPolicy`.
///
/// The autonomous-response fields all carry serde defaults, so a policy written by an older build
/// (or a hand-authored one omitting them) still loads and lands in the safe `Monitor` mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Executables launched from these directories are treated as suspicious.
    pub suspicious_dirs: Vec<String>,
    /// Directories whose file changes we watch (persistence locations, etc.).
    pub watch_dirs: Vec<String>,
    /// Rule ids that are active. Empty means "all built-in rules".
    pub enabled_rules: Vec<String>,
    /// Whether the brain may act on its own verdicts. Defaults to the safe `Monitor`.
    #[serde(default)]
    pub enforcement: EnforcementMode,
    /// Minimum decision score for an autonomous kill in `Enforce` mode.
    #[serde(default = "default_auto_kill_score")]
    pub auto_response_min_score: f32,
    /// Process names that must never be auto-killed.
    #[serde(default = "default_protected_names")]
    pub protected_names: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let home = home_dir().display().to_string();

        // Staging directories a dropped payload runs from, and the auto-run / persistence surfaces
        // to watch — both are OS-specific.
        #[cfg(target_os = "macos")]
        let (suspicious_dirs, watch_dirs) = (
            vec!["/tmp".into(), "/private/tmp".into(), format!("{home}/Downloads")],
            vec![
                format!("{home}/Library/LaunchAgents"),
                "/Library/LaunchAgents".into(),
                "/Library/LaunchDaemons".into(),
            ],
        );
        #[cfg(target_os = "linux")]
        let (suspicious_dirs, watch_dirs) = (
            vec![
                "/tmp".into(),
                "/var/tmp".into(),
                "/dev/shm".into(),
                format!("{home}/Downloads"),
            ],
            vec![
                format!("{home}/.config/autostart"),
                format!("{home}/.config/systemd/user"),
                format!("{home}/.local/share/systemd/user"),
            ],
        );
        #[cfg(target_os = "windows")]
        let (suspicious_dirs, watch_dirs) = (
            vec![
                format!("{home}\\Downloads"),
                format!("{home}\\AppData\\Local\\Temp"),
                "C:\\Windows\\Temp".into(),
            ],
            vec![format!(
                "{home}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
            )],
        );
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let (suspicious_dirs, watch_dirs): (Vec<String>, Vec<String>) =
            (vec!["/tmp".into()], Vec::new());

        Policy {
            suspicious_dirs,
            watch_dirs,
            enabled_rules: Vec::new(),
            enforcement: EnforcementMode::Monitor,
            auto_response_min_score: default_auto_kill_score(),
            protected_names: default_protected_names(),
        }
    }
}

impl Policy {
    /// Whether a rule is active under this policy.
    pub fn rule_enabled(&self, rule_id: &str) -> bool {
        self.enabled_rules.is_empty() || self.enabled_rules.iter().any(|r| r == rule_id)
    }

    /// Whether a process name is on the never-auto-kill protected list.
    pub fn is_protected(&self, name: &str) -> bool {
        self.protected_names.iter().any(|n| n == name)
    }
}

/// A fixed-order numeric feature vector describing one event. This is the brain's input —
/// keep the field order stable so a trained model's weights line up (Phase 2b).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Features {
    /// 1.0 if the executable ran from a policy "suspicious" directory.
    pub from_suspicious_dir: f32,
    /// 1.0 if the binary is unsigned or its provenance is unknown (Phase-0 proxy).
    pub unsigned_or_unknown: f32,
    /// 1.0 if the parent process is a known downloader/interpreter (curl|sh style).
    pub parent_is_downloader: f32,
    /// 0..1 how rare this executable path is *on this host* — from the online baseline.
    pub path_rarity: f32,
    /// 0..1 normalized Shannon entropy of the process name (random names score high).
    pub name_entropy: f32,
    /// 0..1 the launch hour of day, normalized (time-of-day context).
    pub launch_hour_norm: f32,
    /// 1.0 if the event writes a persistence location (LaunchAgents/Daemons plist).
    pub is_persistence_write: f32,
}

impl Features {
    /// Number of features — the model input dimension.
    pub const DIM: usize = 7;

    /// Stable feature names, index-aligned with [`Features::to_vec`].
    pub const NAMES: [&'static str; Self::DIM] = [
        "from_suspicious_dir",
        "unsigned_or_unknown",
        "parent_is_downloader",
        "path_rarity",
        "name_entropy",
        "launch_hour_norm",
        "is_persistence_write",
    ];

    /// Flatten to a fixed-order vector — the model input (Phase 2b).
    pub fn to_vec(&self) -> Vec<f32> {
        vec![
            self.from_suspicious_dir,
            self.unsigned_or_unknown,
            self.parent_is_downloader,
            self.path_rarity,
            self.name_entropy,
            self.launch_hour_norm,
            self.is_persistence_write,
        ]
    }
}

/// Which tier of the brain produced a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionSource {
    /// Deterministic rules only (Tier 0).
    Rules,
    /// Per-host adaptive anomaly baseline only.
    Baseline,
    /// Rules fused with the baseline (the Phase-0 hot-path brain).
    Fused,
    /// The self-trained model (Phase 2b).
    Model,
    /// The cloud LLM strategist (Tier 2).
    Strategist,
}

/// The output of the Decision Brain — the block/approve call that is the centre of Redoubt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub ts_ms: u64,
    /// The block/approve verdict. In Phase 0 (polling sensor) this is advisory — what the brain
    /// *would* enforce once the Phase-1 ESF `AUTH` path can actually block.
    pub verdict: Verdict,
    /// 0.0 (benign) .. 1.0 (malicious).
    pub score: f32,
    /// 0.0 .. 1.0 — grows as the host baseline accumulates evidence (low while still learning).
    pub confidence: f32,
    /// Human-readable "why" — the analyst's note.
    pub reasons: Vec<String>,
    pub source: DecisionSource,
    /// True when the local brain is unsure and wants the Tier-2 strategist to weigh in.
    pub escalate: bool,
    /// The process this decision concerns, if any.
    pub pid: Option<i32>,
}
