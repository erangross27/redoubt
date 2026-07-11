<div align="center">

# Redoubt

**An autonomous, on-device endpoint defender — built for a world where the attacker is also an agent.**

**[redoubt website ↗](https://erangross27.github.io/redoubt/)** · **[Download v0.1.0 ↗](https://github.com/erangross27/redoubt/releases/latest)**

[![CI](https://github.com/erangross27/redoubt/actions/workflows/ci.yml/badge.svg)](https://github.com/erangross27/redoubt/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows%2011-informational)
![Rust](https://img.shields.io/badge/rust-1.74%2B-orange.svg)
![Entitlement‑free](https://img.shields.io/badge/runs-free%2C%20no%20cloud%2C%20no%20account-brightgreen.svg)

</div>

---

The threat has changed. An attacker is no longer a human at a keyboard running a known tool; it's a
fast, adaptive machine that probes, mutates, and moves on its own. Signatures and static rules were
built for the old world. Redoubt is built for the new one.

Redoubt **decides and acts on its own.** It doesn't wait for a signature update or a human analyst.
It learns what "normal" looks like on *this* machine, judges every security-relevant event in that
context, and **neutralizes what doesn't belong** — autonomously, on-device, in microseconds. In
enforce mode it stops the threat itself; no human in the loop.

Because its judgment is learned *per endpoint*, an attacker can't pre-compute what Redoubt will flag.
The uncertainty is the weapon — the *doubt* in Redoubt.

## Contents

[What makes it different](#what-makes-it-different) ·
[The on-device Reasoner](#the-on-device-reasoner-trained-from-scratch) ·
[Status](#status) ·
[Open core](#open-core--free-engine-commercial-prevention-tier) ·
[Install](#install--free-cross-platform-no-account) ·
[See it work](#see-it-work) ·
[Workspace](#workspace) ·
[Documentation](#documentation) ·
[Changelog](#changelog)

## What makes it different

- **It's autonomous.** In enforce mode Redoubt detects a threat and neutralizes it on its own — kills
  the process, quarantines the file — with a guardrailed playbook, not a human waiting to click.

- **It adapts to each machine.** It keeps a live per-host baseline of what's normal *here* and folds
  every new observation back in. A program routine on this host scores low; something never-seen and
  out-of-place scores high. The boundary is learned per endpoint, so it can't be pre-computed around.

- **The intelligence is on-device and ours.** The decision engine runs a compact model *we train and
  ship inside the binary* — no download, no cloud call, no external inference runtime. Every install
  carries working intelligence and **nothing about your machine ever leaves it.**

- **It reasons about incidents with a model we built from scratch.** A tiny transformer —
  *every weight ours, trained from zero* on our own security corpus — runs on each incident to name
  the attack pattern, objective, priority, and response. See below.

- **It's proven against an autonomous attacker.** An attacker agent runs a full kill-chain against
  Redoubt in `redoubt-redteam` — including a closed-loop adaptive campaign that mutates when caught.
  Redoubt stops it at every stage where signature-era defenders let the mission run.

## The on-device Reasoner (trained from scratch)

Redoubt ships a small language model that reasons about security incidents — and it is **entirely
ours**:

- **Trained from zero.** Random weights → trained only on our own self-distilled security corpus. No
  pretrained model, no Llama/Qwen weights, no cloud, no account.
- **Tiny and on-device.** 107 K parameters, **429 KB**, baked into the binary. Inference in
  milliseconds; **no ML framework in the runtime** — a hand-written forward pass over the weights.
- **Verified, not hand-waved.** The from-scratch trainer's backward pass is checked against numerical
  gradients, and a parity test guarantees the trainer and runtime compute identical logits.
- **In the loop.** It runs on every correlated incident and surfaces its independent read alongside
  the rule-based assessment, which remains the authoritative floor.

```
cargo run -p redoubt-strategist --example reasoner_demo
# ── tripped honeytoken ──
#   pattern:  Credential access — honeytoken tripped   priority: P1   confidence: 0.90
#   narrative: … · On-device reasoner (trained-from-scratch model) reads this as
#              "Credential access honeytoken tripped", priority P1, confidence 0.9 —
#              concurs with the rule-based read.
```

Design and build log: [`docs/09-ondevice-model.md`](docs/09-ondevice-model.md) ·
[build checkpoint](docs/09-ondevice-model-checkpoint.md).

> **Honest scope:** it is a *narrow, domain-specific* triage model, not a general chatbot — the
> deliberate trade-off of training from scratch on a budget. It currently reproduces and generalizes
> our rule-based expert logic; feeding it hand-authored and real incident data is what will let it
> eventually exceed those rules.

## Status

A full vertical slice that runs **free — no Apple entitlement, no cloud account, no payment.**

**Working today** (Phases 0, 2, 3, 4, 5):

| Capability | What it does |
| --- | --- |
| Sensing | Process launches (`sysinfo`) + file changes (FSEvents/`notify`), no entitlement |
| Decision engine | Autonomous, adaptive verdict from a self-trained model baked into the binary |
| Detection | Real `codesign` provenance + MITRE ATT&CK rules |
| Incidents | Correlation into scored incidents with a guardrailed autonomous response playbook |
| **Reasoner** | **From-scratch on-device model** naming attack pattern / objective / priority / actions |
| Deception | Credential honeytokens, incl. bait among your real `~/.aws` / `~/.ssh` secrets |
| Self-defense | Tamper detection + force-kill sentinel + ransomware canary |
| Proactive hunts | Dormant-persistence sweep + coarse C2/exfil beacon detection |
| Proving ground | An autonomous attacker vs. Redoubt across 7 campaigns |

**Runs on macOS, Linux, and Windows 11**, each with a per-user installer.

**On the roadmap:** real-time Endpoint Security via ESF (Phase 1 — needs the $100 Apple entitlement),
promoting the Reasoner to the primary path as its corpus grows, and native double-click installers
(`.deb`/`.AppImage`, `.msi`, `.pkg`).

## Open core — free engine, commercial prevention tier

**The Redoubt engine is free and open source (MIT), and stays that way.** Everything documented
above — sensing, the adaptive decision brain, `codesign` + MITRE detection, incident correlation,
the from-scratch on-device Reasoner, deception, self-defense, proactive hunts, and autonomous
detect-and-kill response — you can run, read, fork, and ship at no cost, on macOS, Linux, and
Windows. That's the whole product for an individual, a researcher, or a builder.

**Redoubt Pro** *(planned, commercial)* is the layer an organization pays for. It doesn't gate the
open core — it adds what a fleet needs:

| Redoubt (free, OSS) | Redoubt Pro (planned) |
| --- | --- |
| Detect-and-kill *after* a process starts | **Real-time prevention** — block *before* execution via signed Apple Endpoint Security (ESF) |
| Single-endpoint, local CLI | **Fleet console** — policy, telemetry, and response across many endpoints from one place |
| Community detections + the shipped model | **Managed detections & model updates** + a support SLA |
| Best-effort, community | **Priced support & onboarding** |

The free tier is the credibility and the community; Pro is prevention and management at scale. If
your organization would use the Pro tier, open a
[GitHub issue](https://github.com/erangross27/redoubt/issues) to start the conversation.

## Install — free, cross-platform, no account

Run Redoubt as an always-on **per-user** background service. No `sudo`/admin, no entitlement, no
payment. Same engine on every OS (LaunchAgent / systemd user unit / Scheduled Task), auto-restarted
if it stops.

```sh
# macOS
./dist/install.sh              # MONITOR mode (advisory, safe default)
./dist/install.sh --enforce    # ENFORCE mode (Redoubt acts on its own)

# Linux
./dist/linux/install.sh        # add --enforce to let it act autonomously
```

```powershell
# Windows 11 (PowerShell)
powershell -ExecutionPolicy Bypass -File .\dist\windows\install.ps1        # add -Enforce
```

```sh
redoubtctl status              # confirm it's running
```

**Prefer a prebuilt package?** Each [GitHub Release](https://github.com/erangross27/redoubt/releases)
attaches a self-contained `.tar.gz` / `.zip` per OS (binaries + installer). Full guide:
[`docs/08-packaging.md`](docs/08-packaging.md) · macOS deep-dive:
[`docs/07-local-install.md`](docs/07-local-install.md).

### Run it from a checkout instead

```sh
# Terminal A — start the daemon (sensor → decide → act → command socket)
cargo run -p redoubt-daemon

# Terminal B — talk to it
cargo run -p redoubtctl -- status
cargo run -p redoubtctl -- decisions --limit 20
cargo run -p redoubtctl -- mode enforce   # let Redoubt act autonomously on confident threats
```

## See it work

Four things you can try in a minute each. All are safe — they simulate an attacker's *own* actions.

### 1 · Watch it stop a dropped payload on its own

On Apple Silicon a Mach-O must be at least ad-hoc signed to run, so a realistic dropped payload is
signed *after* it lands:

```sh
cp /bin/sleep /tmp/redoubt-demo
codesign -s - -f /tmp/redoubt-demo      # what a real macOS payload does
/tmp/redoubt-demo 300 &                  # unsigned-provenance binary, launched from /tmp

cargo run -p redoubtctl -- decisions --limit 5
# → [STOP] score 0.94 …  · launched from a suspicious directory
#                         · unsigned/unknown provenance
#                         · never seen on this host — anomalous vs. the learned baseline

cargo run -p redoubtctl -- kill <pid>    # in enforce mode Redoubt does this itself
```

### 2 · Trip a honeytoken (active deception)

`redoubtd` plants decoy credential files in `~/.redoubt/decoys` at start-up and watches them.
Nothing legitimate touches them, so any change is near-certain malicious:

```sh
chmod u+w ~/.redoubt/decoys/aws_credentials
echo 'stolen' >> ~/.redoubt/decoys/aws_credentials   # what an attacker/ransomware does

redoubtctl alerts     # → [CRIT] T1552  Honeytoken accessed …
redoubtctl incidents  # → #N [OPEN] score 0.90  techniques: T1552
redoubtctl strategy N # → P1 "Credential access — honeytoken tripped", 90% — rotate the secrets,
                      #   hunt the accessor  · plus the on-device Reasoner's independent read
```

### 3 · Hunt a foothold planted *before* you installed Redoubt

At start-up (and on a slow timer) Redoubt sweeps launchd persistence surfaces and outbound
connections for things the live event stream never sees — a payload made persistent, a beacon
already phoning home:

```sh
# Simulate a dormant foothold: a LaunchAgent auto-running a /tmp payload.
cat > ~/Library/LaunchAgents/com.evil.persist.plist <<'EOF'
<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.evil.persist</string>
<key>ProgramArguments</key><array><string>/tmp/.cache/payload</string></array>
<key>RunAtLoad</key><true/></dict></plist>
EOF

redoubtctl alerts     # → [CRIT] T1543.001  Persistence foothold in a staging directory …
rm ~/Library/LaunchAgents/com.evil.persist.plist   # clean up the simulation
```

### 4 · Agent vs. agent — prove it against an autonomous attacker

```sh
cargo run -p redoubt-redteam            # an attacker agent runs 7 campaigns (incl. a closed-loop
                                        # adaptive kill-chain that mutates when it's caught)
# → Static classifier  2/7    Naive adaptive  2/7    Redoubt  7/7
```

## Workspace

| Crate | Role |
| --- | --- |
| `redoubt-brain` | The autonomous decision engine: per-host adaptive learning + the trained model that judges each event and decides whether to let it run, act on it, or escalate. |
| `redoubt-core` | Shared vocabulary: `Event`, `Features`, `Decision`, `Policy`, `Verdict`. |
| `redoubt-train` | Offline training pipeline that regenerates the shipped decision model. |
| `redoubt-detect` | Detection depth: real `codesign` enrichment, MITRE ATT&CK rules, YARA (`--features yara`). |
| `redoubt-incident` | Correlates alerts + decisions into scored **incidents** with a rationale + playbook trigger. |
| `redoubt-strategist` | Tier-2 reasoning: rule-based analysis + the on-device Reasoner (*no cloud LLM*). |
| **`redoubt-reason`** | **The Reasoner runtime:** our tokenizer, from-scratch transformer, hand-written inference, baked-in weights. |
| `redoubt-corpus` *(dev)* | Generates the Reasoner's training corpus by self-distilling from the rule-based strategist. |
| `redoubt-reason-train` *(dev)* | The from-scratch, gradient-checked trainer (pure Rust, no ML framework). |
| `redoubt-deception` | Active deception: plants credential honeytokens, raises a Critical `T1552` alert when bait is touched. |
| `redoubt-selfdefense` | Protects the protector: tamper detection, force-kill sentinel, ransomware canary. |
| `redoubt-hunt` | Proactive hunting: persistence surfaces (T1543/T1547), C2/exfil beacons (T1071). |
| `redoubt-redteam` | Agent-vs-agent proving ground: an autonomous attacker vs. three defenders across 7 campaigns. |
| `redoubt-cloud` | Outbound connector — same `Command`/`Response` protocol to a remote control plane (TCP, or TLS via `--features tls`). |
| `redoubt-ipc` | The command protocol (`Command`/`Response`) + local client. One contract, two transports. |
| `redoubt-respond` | The autonomous hand: guardrailed `kill` + file quarantine (moves the binary aside, strips exec bits); network isolation next. |
| `redoubt-sensor-poll` | Phase-0 sensor: process launches (`sysinfo`) + file changes (FSEvents), no entitlement. |
| `redoubt-daemon` | `redoubtd` — wires sensor → detect → deception → decide → correlate → act → socket. |
| `redoubtctl` | The local CLI controller. |

Planned: `redoubt-sensor-esf` (real-time Endpoint Security — needs the $100 Apple entitlement).

## Documentation

| Doc | What's inside |
| --- | --- |
| [`00-vision.md`](docs/00-vision.md) | Goal, north star, what "thinks like a specialist" means. |
| [`01-architecture.md`](docs/01-architecture.md) | Components and the one-protocol-two-transports design. |
| [`02-decision-brain.md`](docs/02-decision-brain.md) | The decision engine: features, baseline, fusion, thresholds. |
| [`03-threat-model.md`](docs/03-threat-model.md) | Attacker agents, MITRE ATT&CK coverage, baseline poisoning. |
| [`04-roadmap.md`](docs/04-roadmap.md) | Phases and versions. |
| [`05-command-protocol.md`](docs/05-command-protocol.md) | The agent↔controller contract. |
| [`06-macos-esf-notes.md`](docs/06-macos-esf-notes.md) | Entitlement, signing, SIP dev mode. |
| [`07-local-install.md`](docs/07-local-install.md) | Run it free on your Mac (monitor vs. enforce). |
| [`08-packaging.md`](docs/08-packaging.md) | Install on macOS, Linux, or Windows 11; the release/CI build pipeline. |
| [`09-ondevice-model.md`](docs/09-ondevice-model.md) | The from-scratch Reasoner: design + [build checkpoint](docs/09-ondevice-model-checkpoint.md). |

## Build & test

```sh
cargo build  --workspace
cargo test   --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs build + test + clippy on macOS,
Linux, and Windows for every push — the standing proof the cross-platform code works on all three,
not just the machine it was written on.

## Changelog

Dates are development milestones; formal `v*` release tags will follow (see
[`docs/08-packaging.md`](docs/08-packaging.md)).

### Unreleased

- **On-device Reasoner** — a from-scratch 107 K-param transformer, trained on-device on a
  self-distilled corpus, baked into the binary, running on every incident with a hand-written Rust
  forward pass and a gradient-checked trainer *(2026-07-11)*.
- **Cross-platform packaging & CI** — per-user installers for macOS / Linux / Windows 11, plus a
  release pipeline building self-contained packages and CI proving build + test + clippy on all three
  OSes *(2026-07-11)*.
- **Proactive hunts** — dormant-persistence sweep (T1543/T1547) and coarse C2/exfil beacon detection
  (T1071).
- **Active deception** — credential honeytokens, incl. bait planted among real `~/.aws`/`~/.ssh`
  secrets, with content-hash tripwires.
- **Self-defense** — binary/agent tamper detection, force-kill sentinel, ransomware mass-modification
  canary.
- **Agent-vs-agent proving ground** — an autonomous attacker across 7 campaigns (incl. a closed-loop
  adaptive kill-chain) vs. three defender architectures.
- **Autonomous response** — guardrailed detect-and-kill in enforce mode (`kill(2)`, entitlement-free).
- **Foundational slice** — Phase-0 sensing, the adaptive decision engine with a self-trained baked-in
  model, `codesign` + MITRE detection, incident correlation, on-device Tier-2 strategist.

## License

MIT — see [`LICENSE`](LICENSE).
