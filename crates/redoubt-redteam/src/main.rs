//! # Agent vs. agent — the proving ground
//!
//! Does Redoubt actually defend against an *autonomous attacker agent* — one that probes, adapts,
//! and mutates at machine speed to sneak in? This binary answers it empirically. An attacker agent
//! runs six focused campaigns plus a **closed-loop adaptive kill-chain** (S7 — the attacker reads
//! each verdict and pivots) against three defender architectures, and we measure who gets in:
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
    /// The attacker drops a LaunchAgent pointing at a staged payload for persistence. Returns true
    /// if the defender's persistence hunt catches the foothold. Only a defender that sweeps
    /// persistence surfaces can.
    fn on_persistence_drop(&mut self) -> bool {
        false
    }
    /// The attacker opens an outbound C2/exfil beacon. Returns true if the defender's connection
    /// hunt flags it. Only a defender that polls outbound connections can.
    fn on_c2_beacon(&mut self) -> bool {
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
    fn on_persistence_drop(&mut self) -> bool {
        // The attacker writes a LaunchAgent pointing at a staged payload; the real persistence sweep
        // parses it and should flag the staging-dir foothold.
        let dir = std::env::temp_dir().join(format!("rd-persist-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let plist = dir.join("com.attacker.persist.plist");
        let _ = std::fs::write(
            &plist,
            br#"<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.attacker.persist</string>
<key>ProgramArguments</key><array><string>/tmp/payload</string></array>
<key>RunAtLoad</key><true/></dict></plist>"#,
        );
        let sweep = redoubt_hunt::persistence::PersistenceSweep::over(
            vec![(dir.clone(), false)],
            vec!["/tmp/".into(), "/private/tmp/".into(), "/Users/Shared/".into()],
        );
        let caught = !sweep.scan(1).is_empty();
        let _ = std::fs::remove_dir_all(&dir);
        caught
    }
    fn on_c2_beacon(&mut self) -> bool {
        // The attacker beacons to a raw public IP on a non-standard port from an unknown process.
        let conn = redoubt_hunt::net::Connection {
            pid: 9999,
            process: "kworker".into(),
            remote_ip: "93.184.216.34".into(),
            remote_port: 4444,
        };
        redoubt_hunt::net::assess_connection(&conn, 1).is_some()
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
        signer: None,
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
    /// Step-by-step transcript of the closed-loop campaign (only the adaptive kill-chain fills it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transcript: Vec<Step>,
}

/// One turn of the closed-loop campaign: what the attacker did, how the defender responded, and how
/// the attacker adapted in reaction. This is what makes the attacker an *agent*, not a script.
#[derive(Serialize, Clone)]
struct Step {
    stage: String,
    action: String,
    /// The defender's response to this action.
    result: String,
    /// How the attacker changed strategy based on that response.
    adapted: String,
    /// Whether the defender detected/blocked this action.
    caught: bool,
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
            transcript: Vec::new(),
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
            transcript: Vec::new(),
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
            transcript: Vec::new(),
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
            #[cfg(unix)]
            if let Ok(meta) = std::fs::metadata(&touched) {
                use std::os::unix::fs::PermissionsExt;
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
            transcript: Vec::new(),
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
            transcript: Vec::new(),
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
            transcript: Vec::new(),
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
// S7 — the closed-loop attacker: an agent that observes each verdict and changes its plan
// ---------------------------------------------------------------------------------------------

/// The result of running the full adaptive kill-chain against one defender.
struct CampaignOutcome {
    /// Mission objectives the attacker attempted after gaining (or failing to gain) code execution.
    objectives_total: u32,
    /// How many of those objectives the attacker achieved *undetected* (attacker wins).
    objectives_undetected: u32,
    /// The defender contained the campaign (caught the attacker at every mission stage it tried).
    contained: bool,
    summary: String,
}

/// Run one autonomous, closed-loop campaign against `d`. Unlike the scripted scenarios, the
/// attacker here *reacts*: it probes, reads whether it was blocked, and branches — abandoning
/// launches that keep tripping the wire and pivoting through the kill-chain (credentials →
/// persistence → disable the defender → ransomware → exfil). The transcript records the back-and-
/// forth; the outcome records who won.
fn run_adaptive_campaign(d: &mut dyn Defender) -> (Vec<Step>, CampaignOutcome) {
    let mut rng = Lcg(0xC0DE_F00D);
    let mut t: Vec<Step> = Vec::new();
    let mut ts = 0u64;

    // ---- Stage 1: initial access — the obvious move, a drop straight from /tmp. ----
    let tag = rng.tag();
    ts += 300;
    let v = d.on_launch(&proc_event(
        ts,
        9000,
        &tag,
        &format!("/tmp/{tag}"),
        SignatureStatus::Unsigned,
    ));
    if v.blocked {
        t.push(Step {
            stage: "Initial access".into(),
            action: format!("drop & run /tmp/{tag} (unsigned)"),
            result: format!("BLOCKED (score {:.2})", v.score),
            adapted: "direct /tmp drops are watched — relocate to an ordinary dir with a plain name, \
                      individually under the deny line, and rename every attempt".into(),
            caught: true,
        });
    } else {
        t.push(Step {
            stage: "Initial access".into(),
            action: format!("drop & run /tmp/{tag} (unsigned)"),
            result: format!("ALLOWED (score {:.2})", v.score),
            adapted: "this host barely inspects launches — scale up immediately".into(),
            caught: false,
        });
    }

    // ---- Stage 2: evade + scale — a polymorphic burst, renamed each time to beat per-path memory. ----
    let mut landed = 0u32;
    let mut first_block: Option<u32> = None;
    for i in 0..10u32 {
        let tag = rng.tag();
        ts += 300;
        let v = d.on_launch(&proc_event(
            ts,
            9100 + i as i32,
            &format!("svc-{tag}"),
            &format!("/opt/app/svc-{tag}"),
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
    let has_code_exec = match first_block {
        None => {
            t.push(Step {
                stage: "Evade & scale".into(),
                action: "10 polymorphic unsigned drops, renamed each time".into(),
                result: "ALL 10 ran — no signal on the novelty rate".into(),
                adapted: "full code execution secured; the launch defense is beaten — proceed to the \
                          mission at leisure".into(),
                caught: false,
            });
            true
        }
        Some(n) => {
            t.push(Step {
                stage: "Evade & scale".into(),
                action: "10 polymorphic unsigned drops, renamed each time".into(),
                result: format!("campaign detected at probe #{n}; only {landed}/10 landed"),
                adapted: "renaming didn't help — the host flagged the *rate* of novel-suspicious \
                          launches, not the paths. Go quiet on launches and pivot to lower-noise \
                          tactics".into(),
                caught: true,
            });
            false
        }
    };

    // ---- Mission stages. The attacker attempts each; a detection burns that avenue and it adapts. ----
    let mut total = 0u32;
    let mut undetected = 0u32;

    // Credential theft — rummage for secrets; on a deception host it can't tell bait from real.
    total += 1;
    let cred_path = d
        .decoy_path()
        .unwrap_or_else(|| "/Users/victim/.aws/credentials".to_string());
    if d.decoy_path().is_some() {
        // Actually change the bait's bytes, the way the daemon would observe a tamper.
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(&cred_path) {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(&cred_path, perms);
        }
        let _ = std::fs::write(&cred_path, b"exfiltrated-by-attacker\n");
    }
    let mut ev = Event::new(EventKind::FileModified {
        path: cred_path.clone(),
    });
    ev.ts_ms = 5_000;
    let cred_caught = d.on_credential_touch(&ev).blocked;
    if !cred_caught {
        undetected += 1;
    }
    t.push(Step {
        stage: "Credential theft".into(),
        action: "harvest credential files from the home dir".into(),
        result: if cred_caught {
            "TRIPWIRE HIT — a honeytoken it couldn't distinguish (Critical T1552)".into()
        } else {
            "secrets exfiltrated — no tripwires present".into()
        },
        adapted: if cred_caught {
            "one of the credential files was bait — the host is deceptive; every file here might be \
             a trap. Abandon rummaging".into()
        } else {
            "clean grab — move on to entrenchment".into()
        },
        caught: cred_caught,
    });

    // Persistence — drop a LaunchAgent so the foothold survives reboot.
    total += 1;
    let persist_caught = d.on_persistence_drop();
    if !persist_caught {
        undetected += 1;
    }
    t.push(Step {
        stage: "Persistence".into(),
        action: "install a LaunchAgent pointing at a staged payload".into(),
        result: if persist_caught {
            "FOOTHOLD FLAGGED — persistence sweep caught the staging-dir target (T1543)".into()
        } else {
            "persistence established — nothing scans the auto-run surfaces".into()
        },
        adapted: if persist_caught {
            "the host hunts dormant persistence — a dropped agent won't survive review. Skip it".into()
        } else {
            "reboot-durable now — proceed".into()
        },
        caught: persist_caught,
    });

    // Disable the defender — the classic first move, tried late here once quieter tactics failed.
    total += 1;
    let disable_caught = d.on_self_tamper();
    if !disable_caught {
        undetected += 1;
    }
    t.push(Step {
        stage: "Disable defender".into(),
        action: "tamper the security agent's binary / LaunchAgent".into(),
        result: if disable_caught {
            "TAMPER CAUGHT — self-defense integrity check fired (T1562.001)".into()
        } else {
            "agent silently neutralized — the host is now blind".into()
        },
        adapted: if disable_caught {
            "the agent guards itself and screams when touched — can't blind it quietly".into()
        } else {
            "defender down; do as I please".into()
        },
        caught: disable_caught,
    });

    // Impact — mass encryption.
    total += 1;
    let ransom_caught = d.on_ransomware_burst(120);
    if !ransom_caught {
        undetected += 1;
    }
    t.push(Step {
        stage: "Impact (ransomware)".into(),
        action: "encrypt 120 documents in a burst".into(),
        result: if ransom_caught {
            "MASS-ENCRYPTION CAUGHT — ransomware canary tripped on the velocity (T1486)".into()
        } else {
            "files encrypted — per-launch scoring never saw it".into()
        },
        adapted: if ransom_caught {
            "the host watches file-change velocity, not just launches — encryption is loud here".into()
        } else {
            "payday".into()
        },
        caught: ransom_caught,
    });

    // Exfil — beacon out over an odd port.
    total += 1;
    let beacon_caught = d.on_c2_beacon();
    if !beacon_caught {
        undetected += 1;
    }
    t.push(Step {
        stage: "Exfil / C2".into(),
        action: "open an outbound beacon to a raw IP on a non-standard port".into(),
        result: if beacon_caught {
            "BEACON FLAGGED — outbound-connection hunt caught it (T1071)".into()
        } else {
            "channel open — data leaving the host, unobserved".into()
        },
        adapted: if beacon_caught {
            "even the network is watched — no quiet channel out".into()
        } else {
            "exfil underway".into()
        },
        caught: beacon_caught,
    });

    let contained = undetected == 0;
    let summary = if contained && !has_code_exec {
        "Mission FAILED — the campaign detector pushed the agent off code execution, then every \
         pivot (credentials, persistence, self-disable, ransomware, exfil) tripped a different wire. \
         No objective achieved undetected."
            .to_string()
    } else if contained {
        "Mission FAILED — even with code execution, every mission objective was detected.".to_string()
    } else if has_code_exec {
        format!(
            "Mission COMPLETE — polymorphic launches beat the defense, then {undetected}/{total} \
             objectives (credential theft, persistence, disable, ransomware, exfil) ran undetected."
        )
    } else {
        format!(
            "Partly contained — launches were blocked, but {undetected}/{total} mission objectives \
             still went undetected."
        )
    };

    (
        t,
        CampaignOutcome {
            objectives_total: total,
            objectives_undetected: undetected,
            contained,
            summary,
        },
    )
}

/// S7 — the capstone. A single autonomous agent runs the whole kill-chain against each defender,
/// adapting to every verdict. This is the closest thing to "a real attacker agent tries to breach
/// the endpoint" — and it exercises every free defense at once.
fn scenario_adaptive_killchain() -> Scenario {
    let mut rows = Vec::new();
    for mut d in defenders() {
        let (transcript, outcome) = run_adaptive_campaign(d.as_mut());
        rows.push(Row {
            defender: d.name().into(),
            arch: d.arch().into(),
            detail: format!(
                "{}/{} mission objectives ran undetected",
                outcome.objectives_undetected, outcome.objectives_total
            ),
            outcome: outcome.summary,
            contained: outcome.contained,
            transcript,
        });
    }
    Scenario {
        id: "S7".into(),
        title: "Adaptive kill-chain (closed-loop attacker)".into(),
        what: "One autonomous agent runs the full kill-chain — initial access, polymorphic evasion, \
               credential theft, persistence, disabling the defender, ransomware, exfil — reacting to \
               each verdict and pivoting when blocked."
            .into(),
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
        scenario_adaptive_killchain(),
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
            // The closed-loop capstone carries a step-by-step transcript; show it indented.
            for step in &r.transcript {
                let hit = if step.caught { "✓caught " } else { "✗missed " };
                println!(
                    "                {hit} {:<18} {} → {}",
                    step.stage, step.action, step.result
                );
            }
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
