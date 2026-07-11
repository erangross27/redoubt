# Redoubt

**An autonomous endpoint defender — built for a world where the attacker is also an agent.**

The threat has changed. An attacker is no longer a human at a keyboard running a known tool; it's a
fast, adaptive machine that probes, mutates, and moves on its own. Signatures and static rules were
built for the old world. Redoubt is built for the new one.

Redoubt **decides and acts on its own.** It doesn't wait for a signature update or a human analyst.
It learns what "normal" looks like on *this* machine, judges every security-relevant event in that
context, and **neutralizes what doesn't belong** — autonomously, on-device, in microseconds. When it
runs in enforce mode, it stops the threat itself; no human in the loop.

Because its judgment is learned *per endpoint*, an attacker can't pre-compute what Redoubt will flag.
The uncertainty is the weapon — the *doubt* in Redoubt.

---

## What makes it different

- **It's autonomous.** In enforce mode Redoubt detects a threat and neutralizes it on its own — kills
  the process, quarantines the file — with a guardrailed playbook, not a human waiting to click.

- **It adapts to each machine.** It keeps a live per-host baseline of what's normal *here* and folds
  every new observation back in. A program routine on this Mac scores low; something never-seen and
  out-of-place scores high. The boundary is learned per endpoint, so it can't be pre-computed around.

- **The intelligence is on-device and ours.** The decision engine runs a compact model *we train and
  ship inside the binary* (`include_str!`) — no download, no cloud call, no external inference
  runtime. Every install carries working intelligence and **nothing about your machine ever leaves
  it.**

- **It's fast and explainable.** Every decision comes back with a score, a confidence, and
  human-readable reasons — the analyst's note — in microseconds, so you can see *why* it acted.

- **It escalates the hard calls.** Ambiguous cases go to an on-device analyst
  (`redoubt-strategist`, ours — *no cloud LLM*) that names the attack pattern, the objective, the
  priority, and the recommended actions. It reasons off the hot path; the live defense never blocks
  on it, and nothing leaves the host.

- **It's proven against an autonomous attacker.** An attacker agent runs a full kill-chain against
  Redoubt in `redoubt-redteam` — including a closed-loop adaptive campaign that mutates when it's
  caught. Redoubt stops it at every stage where signature-era defenders let the mission run.

---

## Status

A full vertical slice that runs **free — no Apple entitlement, no cloud account, no payment.**

**Working today** (Phases 0, 2, 3, 4, 5):

- Process + file sensing (`sysinfo` + FSEvents/`notify`), no entitlement required
- The **autonomous, adaptive decision engine**, driven by a self-trained model baked into the binary
- Real `codesign` provenance + MITRE ATT&CK detection
- Incident correlation with a guardrailed **autonomous** response playbook
- An on-device analyst (`redoubt-strategist`) and an outbound cloud connector
- **Active deception** — credential honeytokens, incl. bait planted among your real
  `~/.aws` / `~/.ssh` secrets
- **Self-defense** — tamper detection + force-kill sentinel + ransomware canary
- **Proactive hunts** — dormant-persistence sweep + coarse C2/exfil beacon detection
- **Agent-vs-agent proving ground** — an autonomous attacker vs. Redoubt across 7 campaigns

**Runs on macOS, Linux, and Windows 11**, each with a per-user installer.

**On the roadmap:** real-time Endpoint Security via ESF (Phase 1 — needs the $100 Apple
entitlement), and a deeper on-device reasoning layer to replace today's heuristic analyst. Today's
"intelligence" is a trained adaptive model plus rules and heuristic triage — genuinely autonomous and
adaptive, and honestly *not yet* a large-language-model reasoning agent.

---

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

---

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
redoubtctl strategy N # → P1 "Credential access — honeytoken tripped", 90% —
                      #   rotate the secrets, hunt the accessor (not "quarantine the decoy")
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

---

## Retrain the shipped model

```sh
cargo run -p redoubt-train               # fits the model, prints accuracy + weights,
                                         # regenerates crates/redoubt-brain/models/redoubt-model.json
cargo build -p redoubt-daemon            # the new weights bake into the binary
```

The daemon loads the baked-in model by default, or a `~/.redoubt/model.json` override if present.
`redoubtctl status` shows which model is live.

---

## Workspace

| Crate | Role |
| --- | --- |
| `redoubt-brain` | The autonomous decision engine: per-host adaptive learning + the trained model that judges each event and decides whether to let it run, act on it, or escalate. |
| `redoubt-core` | Shared vocabulary: `Event`, `Features`, `Decision`, `Policy`, `Verdict`. |
| `redoubt-train` | Offline training pipeline that regenerates the shipped, baked-in model. |
| `redoubt-detect` | Detection depth: real `codesign` enrichment, MITRE ATT&CK rules, YARA (`--features yara`). |
| `redoubt-incident` | Correlates alerts + decisions into scored **incidents** with a rationale + playbook trigger. |
| `redoubt-strategist` | On-device analyst (ours, *no cloud LLM*): names the attack pattern, objective, priority, actions. |
| `redoubt-deception` | Active deception: plants credential honeytokens, raises a Critical `T1552` alert when bait is touched. |
| `redoubt-selfdefense` | Protects the protector: tamper-detects Redoubt's own binary/agent, flags force-kill restarts, ransomware canary. |
| `redoubt-hunt` | Proactive hunting: sweeps persistence surfaces (T1543/T1547), polls connections for C2/exfil beacons (T1071). |
| `redoubt-redteam` | Agent-vs-agent proving ground: an autonomous attacker vs. three defender architectures across 7 campaigns. |
| `redoubt-cloud` | Outbound connector — same `Command`/`Response` protocol to a remote control plane (TCP, or TLS via `--features tls`). |
| `redoubt-ipc` | The command protocol (`Command`/`Response`) + local client. One contract, two transports. |
| `redoubt-respond` | The autonomous hand: guardrailed `kill` / response; quarantine / isolate next. |
| `redoubt-sensor-poll` | Phase-0 sensor: process launches (`sysinfo`) + file changes (FSEvents), no entitlement. |
| `redoubt-daemon` | `redoubtd` — wires sensor → detect → deception → decide → correlate → act → socket. |
| `redoubtctl` | The local CLI controller. |

Planned: `redoubt-sensor-esf` (real-time Endpoint Security — needs the $100 Apple entitlement).

---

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
| [`07-local-install.md`](docs/07-local-install.md) | **Run it free on your Mac** (monitor vs. enforce). |
| [`08-packaging.md`](docs/08-packaging.md) | **Install on macOS, Linux, or Windows 11**; the release/CI build pipeline. |
| [`09-ondevice-model.md`](docs/09-ondevice-model.md) | **The Redoubt Reasoner** — a from-scratch, on-device reasoning model we train ourselves ([build checkpoint](docs/09-ondevice-model-checkpoint.md)). |

---

## Build & test

```sh
cargo build  --workspace
cargo test   --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs build + test + clippy on
macOS, Linux, and Windows for every push — the standing proof the cross-platform code works on all
three, not just the machine it was written on.

## License

MIT — see [`LICENSE`](LICENSE).
