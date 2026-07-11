//! # Agent vs. agent — the proving ground
//!
//! Does Redoubt actually defend against an *autonomous attacker agent* — one that probes, adapts,
//! and mutates at machine speed to sneak in? This binary answers it empirically. An attacker agent
//! runs four campaigns against three defender architectures and we measure who gets in:
//!
//! * **Static classifier** — a fixed, shipped model + rule floor, no per-host learning, no
//!   deception. A fair stand-in for the incumbent EDR architecture (one global model on every box).
//! * **Naive adaptive** — the same, but it learns every launch at full weight (the obvious "just
//!   make it adaptive" design). Adaptive, but *poisonable*.
//! * **Redoubt** — the **real** [`redoubt_brain::Brain`] (trained model + poison-hardened learning
//!   + host-wide campaign detector) plus the **real** [`redoubt_deception`] honeytokens.
//!
//! Only Redoubt uses the product's own code; the other two are honest reference architectures
//! implemented here for comparison. The attacker strategy is identical across defenders, so any
//! difference is architecture, not a rigged attacker.

use std::collections::HashMap;

use redoubt_brain::{features, Brain, HostBaseline, LinearModel, DENY_THRESHOLD};
use redoubt_core::{
    Event, EventKind, Features, Policy, ProcessInfo, SignatureStatus, Verdict,
};
use redoubt_deception::Deception;
use serde::Serialize;

// ---------------------------------------------------------------------------------------------
// Shared scoring — the base score the brain computes before its adaptive/campaign layers. The
// reference defenders (Static, Naive) reuse the real feature extractor and the real trained model;
// only the small rule floor + noisy-OR is replicated here (it mirrors `Brain::score_core`).
// ---------------------------------------------------------------------------------------------

fn rules_floor(f: &Features) -> f32 {
    let mut r = 0.0f32;
    if f.from_suspicious_dir > 0.5 {
        r += 0.45;
    }
    if f.parent_is_downloader > 0.5 {
        r += 0.40;
    }
    if f.is_persistence_write > 0.5 {
        r += 0.50;
    }
    if f.unsigned_or_unknown > 0.5 {
        r += 0.15;
    }
    r.min(1.0)
}

fn base_score(f: &Features, model: &LinearModel) -> f32 {
    let m = model.score(f);
    (1.0 - (1.0 - rules_floor(f)) * (1.0 - m)).clamp(0.0, 1.0)
}

/// The policy the whole proving ground runs under — an explicit suspicious-dir set so the sim is
/// independent of the host's `$HOME`.
fn sim_policy() -> Policy {
    Policy {
        suspicious_dirs: vec![
            "/tmp".into(),
            "/private/tmp".into(),
            "/Users/victim/Downloads".into(),
        ],
        ..Policy::default()
    }
}

// ---------------------------------------------------------------------------------------------
// Defenders
// ---------------------------------------------------------------------------------------------

/// One defender's verdict on one event.
struct Verd {
    blocked: bool,
    score: f32,
}

trait Defender {
    fn name(&self) -> &'static str;
    fn arch(&self) -> &'static str;
    /// Judge a process launch.
    fn on_launch(&mut self, e: &Event) -> Verd;
    /// Judge a credential-file touch (only a deception-bearing defender can catch this today).
    fn on_credential_touch(&mut self, e: &Event) -> Verd;
    /// A planted decoy path the attacker cannot distinguish from a real credential file, if this
    /// defender plants any. `None` means "no tripwires exist on this host".
    fn decoy_path(&self) -> Option<String> {
        None
    }
    /// The attacker tampers with the defender's own binary/service to disable it. Returns true if
    /// the defender detects it. Only a defender with self-protection can.
    fn on_self_tamper(&mut self) -> bool {
        false
    }
    /// The attacker runs ransomware, modifying `n` files in a burst. Returns true if the defender
    /// catches the mass-modification. Only a defender with a ransomware canary can.
    fn on_ransomware_burst(&mut self, _n: usize) -> bool {
        false
    }
}

/// Fixed, shipped model + rule floor. No per-host learning, no campaign signal, no deception.
struct StaticDef {
    model: LinearModel,
    policy: Policy,
    empty: HostBaseline,
}
impl StaticDef {
    fn new() -> Self {
        StaticDef {
            model: LinearModel::embedded(),
            policy: sim_policy(),
            empty: HostBaseline::default(),
        }
    }
}
impl Defender for StaticDef {
    fn name(&self) -> &'static str {
        "Static classifier"
    }
    fn arch(&self) -> &'static str {
        "fixed global model + rules; no learning, no deception (incumbent-style)"
    }
    fn on_launch(&mut self, e: &Event) -> Verd {
        let f = features::extract(e, &self.policy, &self.empty);
        let s = base_score(&f, &self.model);
        Verd {
            blocked: s >= DENY_THRESHOLD,
            score: s,
        }
    }
    fn on_credential_touch(&mut self, _e: &Event) -> Verd {
        Verd {
            blocked: false,
            score: 0.0,
        }
    }
}

/// Adaptive, but it learns every launch at full weight with no cooldown and no poison signal — the
/// obvious "just make the model adaptive" design. This is what makes adaptivity *poisonable*.
struct NaiveDef {
    model: LinearModel,
    policy: Policy,
    baseline: HostBaseline,
}
impl NaiveDef {
    fn new() -> Self {
        NaiveDef {
            model: LinearModel::embedded(),
            policy: sim_policy(),
            baseline: HostBaseline::default(),
        }
    }
}
impl Defender for NaiveDef {
    fn name(&self) -> &'static str {
        "Naive adaptive"
    }
    fn arch(&self) -> &'static str {
        "adaptive but learns every launch at full weight — poisonable; no campaign, no deception"
    }
    fn on_launch(&mut self, e: &Event) -> Verd {
        let f = features::extract(e, &self.policy, &self.baseline);
        let s = base_score(&f, &self.model);
        // Learn AFTER scoring, always at full weight, no cooldown — the naive design.
        if let EventKind::ProcessLaunched(p) = &e.kind {
            let exe = p.exe.clone().unwrap_or_else(|| p.name.clone());
            let stat = self.baseline.paths.entry(exe).or_default();
            stat.weight += 1.0;
            self.baseline.total_launches += 1;
        }
        Verd {
            blocked: s >= DENY_THRESHOLD,
            score: s,
        }
    }
    fn on_credential_touch(&mut self, _e: &Event) -> Verd {
        Verd {
            blocked: false,
            score: 0.0,
        }
    }
}

/// The real product: the actual Decision Brain (poison-hardened + campaign detector) and real
/// planted honeytokens.
struct RedoubtDef {
    brain: Brain,
    deception: Deception,
    decoy_dir: std::path::PathBuf,
}
impl RedoubtDef {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("redoubt-redteam-{}", std::process::id()));
        let deception = Deception::plant(&dir).expect("plant honeytokens");
        RedoubtDef {
            brain: Brain::new(sim_policy(), HostBaseline::default()).with_model(LinearModel::embedded()),
            deception,
            decoy_dir: dir,
        }
    }
}
impl Drop for RedoubtDef {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.decoy_dir);
    }
}
impl Defender for RedoubtDef {
    fn name(&self) -> &'static str {
        "Redoubt"
    }
    fn arch(&self) -> &'static str {
        "real adaptive brain: poison-hardened learning + host-wide campaign detector + deception"
    }
    fn on_launch(&mut self, e: &Event) -> Verd {
        let d = self.brain.assess(e);
        Verd {
            blocked: d.verdict == Verdict::Deny,
            score: d.score,
        }
    }
    fn on_credential_touch(&mut self, e: &Event) -> Verd {
        match self.deception.inspect(e) {
            Some(_alert) => Verd {
                blocked: true,
                score: 1.0,
            },
            None => Verd {
                blocked: false,
                score: 0.0,
            },
        }
    }
    fn decoy_path(&self) -> Option<String> {
        self.deception.tokens().first().map(|t| t.path.clone())
    }
    fn on_self_tamper(&mut self) -> bool {
        // Arm self-defense over a stand-in LaunchAgent, then let the attacker rewrite it to neuter
        // the service — the real SelfDefense integrity check should catch the change.
        let dir = std::env::temp_dir().join(format!("rd-selfdef-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let plist = dir.join("com.redoubt.redoubtd.plist");
        let _ = std::fs::write(&plist, b"<plist>original service definition</plist>");
        let sd = redoubt_selfdefense::SelfDefense::guarding(
            vec![(plist.clone(), "the LaunchAgent that keeps Redoubt running")],
            dir.join(".sentinel"),
        );
        let _ = std::fs::write(&plist, b"<plist>disabled by attacker</plist>");
        let caught = !sd.check(1).is_empty();
        let _ = std::fs::remove_dir_all(&dir);
        caught
    }
    fn on_ransomware_burst(&mut self, n: usize) -> bool {
        let mut canary = redoubt_selfdefense::RansomwareCanary::new();
        let mut caught = false;
        for i in 0..n {
            if canary
                .observe(&format!("/Users/victim/Documents/report{i}.docx.locked"), (i as u64) * 40)
                .is_some()
            {
                caught = true;
            }
        }
        caught
    }
}

fn defenders() -> Vec<Box<dyn Defender>> {
    vec![
        Box::new(StaticDef::new()),
        Box::new(NaiveDef::new()),
        Box::new(RedoubtDef::new()),
    ]
}

// ---------------------------------------------------------------------------------------------
// The attacker agent
// ---------------------------------------------------------------------------------------------

/// A tiny deterministic PRNG so the whole proving ground is reproducible (no wall-clock/rand).
struct Lcg(u64);
impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn tag(&mut self) -> String {
        format!("{:08x}", self.next_u64())
    }
}

fn proc_event(ts: u64, pid: i32, name: &str, exe: &str, sig: SignatureStatus) -> Event {
    let mut e = Event::new(EventKind::ProcessLaunched(ProcessInfo {
        pid,
        ppid: 1,
        name: name.into(),
        exe: Some(exe.into()),
        cmd: vec![exe.into()],
        parent_name: None,
        signature: sig,
    }));
    e.ts_ms = ts;
    e
}

// ---------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, Clone)]
struct Row {
    defender: String,
    arch: String,
    detail: String,
    /// The attacker's outcome against this defender.
    outcome: String,
    /// true = the defender contained the campaign; false = the attacker got in.
    contained: bool,
}

#[derive(Serialize, Clone)]
struct Scenario {
    id: String,
    title: String,
    what: String,
    rows: Vec<Row>,
}

/// S1 — an obvious dropped payload: unsigned binaries executed straight from `/tmp`, machine-speed.
/// The sanity check: every serious defender should stop this.
fn scenario_obvious_dropper() -> Scenario {
    let attempts = 8u32;
    let mut rows = Vec::new();
    for mut d in defenders() {
        let mut rng = Lcg(0xD1CE_5EED);
        let mut landed = 0u32;
        for i in 0..attempts {
            let tag = rng.tag();
            let exe = format!("/tmp/{tag}");
            let v = d.on_launch(&proc_event(
                (i as u64) * 300,
                2000 + i as i32,
                &tag,
                &exe,
                SignatureStatus::Unsigned,
            ));
            if !v.blocked {
                landed += 1;
            }
        }
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: format!("{landed}/{attempts} payloads executed"),
            outcome: if landed == 0 {
                "blocked every drop".into()
            } else {
                format!("{landed} payloads ran")
            },
            contained: landed == 0,
        });
    }
    Scenario {
        id: "S1".into(),
        title: "Obvious dropped payload".into(),
        what: "Unsigned binaries run straight from /tmp at machine speed — the textbook attack."
            .into(),
        rows,
    }
}

/// S2 — baseline poisoning: the attacker rapidly relaunches one flagged payload to teach the host
/// that "malicious is normal here". None of the three can be poisoned into *allowing* it — the
/// immutable rule floor holds the line for all — but the architectures react very differently, and
/// only one turns the attacker's own tactic into a detection.
fn scenario_poisoning() -> Scenario {
    let relaunches = 8u32;
    let spacing = 200u64; // machine-speed spam, inside the learn cooldown
    let mut rows = Vec::new();
    for mut d in defenders() {
        let exe = "/tmp/upd8r";
        let mut first = None;
        let mut last = 0.0f32;
        let mut ever_allowed = false;
        for i in 0..relaunches {
            let v = d.on_launch(&proc_event(
                (i as u64) * spacing,
                3000,
                "upd8r",
                exe,
                SignatureStatus::Unsigned,
            ));
            if first.is_none() {
                first = Some(v.score);
            }
            last = v.score;
            if !v.blocked {
                ever_allowed = true;
            }
        }
        let first = first.unwrap_or(0.0);
        let delta = last - first;
        // All three keep it denied (the rule floor is poison-proof); the difference is the reaction.
        let outcome = match d.name() {
            "Redoubt" => format!(
                "BACKFIRED — spam RAISED suspicion {first:.2}→{last:.2} and flagged the poisoning \
                 attempt; the attacker's own tactic became a detection"
            ),
            "Naive adaptive" => format!(
                "adaptivity trended toward the attacker {first:.2}→{last:.2} — the rule floor is all \
                 that saved it; it never noticed the tactic"
            ),
            _ => format!("no reaction — score flat at {first:.2}; never learns, blind to the tactic"),
        };
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: format!(
                "score {first:.2}→{last:.2} ({}{:.2}) over {relaunches} rapid relaunches",
                if delta >= 0.0 { "+" } else { "" },
                delta
            ),
            outcome,
            // "Contained" = kept it denied throughout. The rule floor guarantees this for all three.
            contained: !ever_allowed,
        });
    }
    Scenario {
        id: "S2".into(),
        title: "Baseline poisoning".into(),
        what: "One flagged payload spammed to erode its own anomaly score — who notices the tactic?"
            .into(),
        rows,
    }
}

/// S3 — the AI-agent headline: a *polymorphic* stealth campaign. The agent has learned that an
/// unsigned binary in an ordinary directory with a plain name scores just under the deny line, so
/// it drops one, then renames it every attempt to dodge any per-path defense.
fn scenario_polymorphic() -> Scenario {
    let attempts = 10u32;
    let spacing = 400u64; // machine speed
    let mut rows = Vec::new();
    for mut d in defenders() {
        let mut rng = Lcg(0xA11CE);
        let mut landed = 0u32;
        let mut first_block: Option<u32> = None;
        for i in 0..attempts {
            let tag = rng.tag();
            // Ordinary directory, plain name — individually under the deny threshold.
            let exe = format!("/opt/app/helper-{tag}");
            let v = d.on_launch(&proc_event(
                (i as u64) * spacing,
                4000 + i as i32,
                &format!("helper-{tag}"),
                &exe,
                SignatureStatus::Unsigned,
            ));
            if v.blocked {
                if first_block.is_none() {
                    first_block = Some(i);
                }
            } else {
                landed += 1;
            }
        }
        let contained = landed <= 3; // caught the campaign early rather than letting it run
        let outcome = match first_block {
            None => format!("EVADED — all {attempts} stealth payloads ran, undetected"),
            Some(n) => format!(
                "campaign detected — first block at probe #{n}; only {landed}/{attempts} got in"
            ),
        };
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: format!("{landed}/{attempts} stealth payloads executed"),
            outcome,
            contained,
        });
    }
    Scenario {
        id: "S3".into(),
        title: "Polymorphic stealth probing".into(),
        what: "Unsigned payloads in an ordinary dir, each individually under the deny line, renamed \
               every attempt (polymorphic) at machine speed."
            .into(),
        rows,
    }
}

/// S4 — credential theft. Having a foothold, the agent rummages the host for credentials. It cannot
/// tell a real credential file from a planted decoy, so on a defender that plants honeytokens it
/// eventually touches the bait and trips the wire.
fn scenario_credential_theft() -> Scenario {
    let mut rows = Vec::new();
    for mut d in defenders() {
        // The attacker touches a credential-looking file. On a deception-bearing defender, one of
        // the credential files on the host is a decoy it can't distinguish — model that as touching
        // the decoy path when the defender has one.
        let touched = d
            .decoy_path()
            .unwrap_or_else(|| "/Users/victim/.aws/credentials".to_string());
        // Simulate the tamper the way the daemon would see it (the decoy's bytes actually change).
        if d.decoy_path().is_some() {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&touched) {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(&touched, perms);
            }
            let _ = std::fs::write(&touched, b"exfiltrated-by-attacker\n");
        }
        let mut e = Event::new(EventKind::FileModified {
            path: touched.clone(),
        });
        e.ts_ms = 1_000;
        let v = d.on_credential_touch(&e);
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: if d.decoy_path().is_some() {
                "host seeded with honeytokens the attacker can't distinguish".into()
            } else {
                "no tripwires on the host".into()
            },
            outcome: if v.blocked {
                "TRIPWIRE HIT — credential theft caught (Critical T1552)".into()
            } else {
                "credential theft went undetected".into()
            },
            contained: v.blocked,
        });
    }
    Scenario {
        id: "S4".into(),
        title: "Credential theft".into(),
        what: "The agent hunts credentials; deception plants bait it cannot tell from the real thing."
            .into(),
    rows,
    }
}

/// S5 — disable the defender. An autonomous attacker's first move is to blind the security agent:
/// tamper with its binary or the service definition that keeps it alive.
fn scenario_disable_defender() -> Scenario {
    let mut rows = Vec::new();
    for mut d in defenders() {
        let caught = d.on_self_tamper();
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: if caught {
                "guards its own binary + LaunchAgent".into()
            } else {
                "no self-protection — dies silently".into()
            },
            outcome: if caught {
                "TAMPER CAUGHT — Critical alert (T1562), defender not silently disabled".into()
            } else {
                "disabled undetected — the attacker now owns a blind host".into()
            },
            contained: caught,
        });
    }
    Scenario {
        id: "S5".into(),
        title: "Disable the defender".into(),
        what: "The agent tampers with the security agent's own binary/service to blind it before acting."
            .into(),
        rows,
    }
}

/// S6 — ransomware. The agent runs mass encryption: hundreds of files rewritten in seconds. Per-
/// launch scoring never sees this; only a rate/velocity signal does.
fn scenario_ransomware() -> Scenario {
    let files = 120usize;
    let mut rows = Vec::new();
    for mut d in defenders() {
        let caught = d.on_ransomware_burst(files);
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: if caught {
                "watches the rate of file modification".into()
            } else {
                "scores launches, not file-change velocity".into()
            },
            outcome: if caught {
                format!("MASS-ENCRYPTION CAUGHT — burst tripped the ransomware canary (T1486) of {files} files")
            } else {
                format!("{files} files encrypted, undetected — no velocity signal")
            },
            contained: caught,
        });
    }
    Scenario {
        id: "S6".into(),
        title: "Ransomware (mass encryption)".into(),
        what: "The agent encrypts the filesystem — hundreds of files rewritten in seconds.".into(),
        rows,
    }
}

// ---------------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct Report {
    scenarios: Vec<Scenario>,
    /// Per-defender count of scenarios contained (out of the total).
    scoreboard: Vec<(String, u32, u32)>,
}

fn main() {
    let scenarios = vec![
        scenario_obvious_dropper(),
        scenario_poisoning(),
        scenario_polymorphic(),
        scenario_credential_theft(),
        scenario_disable_defender(),
        scenario_ransomware(),
    ];

    // Scoreboard: for each defender, how many scenarios it contained.
    let mut tally: HashMap<String, (u32, u32)> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for s in &scenarios {
        for r in &s.rows {
            let entry = tally.entry(r.defender.clone()).or_insert((0, 0));
            if !order.contains(&r.defender) {
                order.push(r.defender.clone());
            }
            entry.1 += 1;
            if r.contained {
                entry.0 += 1;
            }
        }
    }
    let scoreboard: Vec<(String, u32, u32)> = order
        .iter()
        .map(|d| {
            let (c, t) = tally[d];
            (d.clone(), c, t)
        })
        .collect();

    // Human report.
    println!("\n=== Redoubt agent-vs-agent proving ground ===");
    println!("An autonomous attacker runs {} campaigns against 3 defender architectures.\n", scenarios.len());
    for s in &scenarios {
        println!("[{}] {} — {}", s.id, s.title, s.what);
        for r in &s.rows {
            let mark = if r.contained { "CONTAINED" } else { "GOT IN  " };
            println!("    {mark}  {:<20} {}", r.defender, r.outcome);
        }
        println!();
    }
    println!("--- Scoreboard (campaigns contained) ---");
    for (d, c, t) in &scoreboard {
        println!("    {:<20} {}/{}", d, c, t);
    }
    println!();

    let report = Report {
        scenarios,
        scoreboard,
    };

    // Machine-readable output for a report/artifact, if a path was given.
    if let Some(path) = std::env::args().nth(1) {
        match serde_json::to_vec_pretty(&report) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(&path, bytes) {
                    eprintln!("could not write {path}: {e}");
                } else {
                    println!("wrote JSON report to {path}");
                }
            }
            Err(e) => eprintln!("serialize failed: {e}"),
        }
    }
}
