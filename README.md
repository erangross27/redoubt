# Redoubt

**An autonomous, on-device endpoint defender for macOS — built around a Decision Brain.**

Redoubt watches everything security-relevant happening on a host, and for each event its
**Decision Brain** makes the call that matters: *allow or deny*. The brain is the star. Everything
else — sensors, protocol, responder — is plumbing that feeds it or carries out its verdict.

What makes the brain worth building:

- **It is our own trained model, shipped in the installer.** `redoubt-train` fits a compact model we
  own; the weights are committed and **baked into the binary** (`include_str!`), so every install
  carries a working model with no download and no external inference runtime. It runs fully
  on-device.
- **It runs on-device and adapts.** It keeps a per-host baseline of what "normal" looks like *here*
  and folds every observation back in — and that baseline feeds the model. A program that is routine
  on this Mac scores low; something never-seen and out-of-place scores high. Because that boundary is
  learned per endpoint, an attacker cannot pre-compute what Redoubt will flag — the uncertainty is
  the weapon (the *doubt* in Redoubt).
- **It is fast and explainable.** The model plus a rules floor returns a verdict, a score, a
  confidence, and human-readable reasons — the analyst's note — in microseconds. If linear capacity
  ever runs out, a `tract`/ONNX backend slots in behind the same call without changing anyone
  downstream.
- **It escalates, it doesn't guess.** Uncertain cases are flagged for a Tier-2 **on-device
  strategist** (`redoubt-strategist`, ours — no cloud LLM) that reasons about the hard ones off the
  hot path: named attack pattern, objective, priority, and recommended actions. The local brain
  never blocks on it, and nothing leaves the host.

> Status: **Phases 0, 2, 3, 4, 5 complete (v0.x)** — a full vertical slice that runs **free, with no
> Apple entitlement**. Process + file sensing; the adaptive brain **driven by a self-trained model
> baked into the binary**; real `codesign` + MITRE detection; incident correlation with a guardrailed
> auto-response playbook; an outbound cloud connector; an **on-device Tier-2 strategist**; and
> **active deception** (credential honeytokens, incl. bait among your real `~/.aws`/`~/.ssh`
> secrets); **self-defense** (tamper + force-kill + ransomware canary); and **proactive hunts**
> (dormant-persistence sweep + coarse C2/exfil beacons). The core defense **runs on macOS, Linux, and
> Windows 11** with per-OS installers. Only **Phase 1** (real-time Endpoint Security) is deferred — it
> needs the $100 Apple entitlement.

## Quick start

```sh
# Terminal A — start the daemon (sensor → brain → command socket)
cargo run -p redoubt-daemon

# Terminal B — talk to it
cargo run -p redoubtctl -- status
cargo run -p redoubtctl -- decisions --limit 20
cargo run -p redoubtctl -- mode enforce   # brain autonomously kills confident denials
```

### Run it for real — free, cross-platform, no account

Install Redoubt as an always-on **per-user** background service — no `sudo`/admin, no entitlement,
no payment. Same model on every OS (LaunchAgent / systemd user unit / Scheduled Task), auto-restarted
if it stops:

```sh
# macOS
./dist/install.sh              # MONITOR mode (advisory, safe default)
./dist/install.sh --enforce    # ENFORCE mode (autonomous detect-and-kill)

# Linux
./dist/linux/install.sh        # or --enforce

# Windows 11 (PowerShell)
powershell -ExecutionPolicy Bypass -File .\dist\windows\install.ps1   # or -Enforce

redoubtctl status
```

Prefer a prebuilt package? Each [GitHub Release](https://github.com/erangross27/redoubt/releases)
attaches a self-contained `.tar.gz` / `.zip` per OS (binaries + installer). Full guide:
[`docs/08-packaging.md`](docs/08-packaging.md) · macOS deep-dive:
[`docs/07-local-install.md`](docs/07-local-install.md).

### See the brain deny something

On Apple Silicon a Mach-O must be at least ad-hoc signed to run, so a realistic "dropped payload"
is signed after landing:

```sh
cp /bin/sleep /tmp/redoubt-demo
codesign -s - -f /tmp/redoubt-demo      # what a real macOS payload does
/tmp/redoubt-demo 300 &                  # unsigned-provenance binary, launched from /tmp

cargo run -p redoubtctl -- decisions --limit 5
# → [DENY] score 0.94 …  · launched from a suspicious directory
#                         · unsigned/unknown provenance
#                         · rarely seen on this host (rarity 1.00) — anomalous vs. the baseline

cargo run -p redoubtctl -- kill <pid>    # the command→action path the web console will reuse
```

### Trip a honeytoken (active deception)

`redoubtd` plants decoy credential files in `~/.redoubt/decoys` at start-up and watches them.
Nothing legitimate touches them, so any change is a near-certain-malicious signal:

```sh
chmod u+w ~/.redoubt/decoys/aws_credentials
echo 'stolen' >> ~/.redoubt/decoys/aws_credentials   # what an attacker/ransomware does

redoubtctl alerts     # → [CRIT] T1552  Honeytoken accessed …
redoubtctl incidents  # → #N [OPEN] score 0.90  techniques: T1552
redoubtctl strategy N # → P1 "Credential access — honeytoken tripped", 90% —
                      #   rotate the secrets, hunt the accessor (not "quarantine the decoy")
```

### Hunt for a foothold planted before you installed Redoubt

At start-up (and on a slow timer) Redoubt sweeps the launchd persistence surfaces and outbound
connections for things the live event stream never sees — a payload made persistent, a beacon
already phoning home:

```sh
# Simulate a dormant foothold an attacker left behind: a LaunchAgent auto-running a /tmp payload.
cat > ~/Library/LaunchAgents/com.evil.persist.plist <<'EOF'
<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.evil.persist</string>
<key>ProgramArguments</key><array><string>/tmp/.cache/payload</string></array>
<key>RunAtLoad</key><true/></dict></plist>
EOF

redoubtctl alerts     # → [CRIT] T1543.001  Persistence foothold in a staging directory …
rm ~/Library/LaunchAgents/com.evil.persist.plist   # clean up the simulation
```

### Prove it against an autonomous attacker

```sh
cargo run -p redoubt-redteam            # an attacker agent runs 7 campaigns (incl. a closed-loop
                                        # adaptive kill-chain) vs. 3 defender architectures
# → Static classifier  2/7    Naive adaptive  2/7    Redoubt  7/7
```

### Retrain the shipped model

```sh
cargo run -p redoubt-train               # fits the model, prints accuracy + weights,
                                         # regenerates crates/redoubt-brain/models/redoubt-model.json
cargo build -p redoubt-daemon            # the new weights bake into the binary
```

The daemon loads the baked-in model by default, or a `~/.redoubt/model.json` override if present.
`redoubtctl status` shows which model is live.

## Workspace

| Crate | Role |
| --- | --- |
| `redoubt-core` | Shared vocabulary: `Event`, `Features`, `Decision`, `Policy`, `Verdict`. |
| **`redoubt-brain`** | **The star.** Feature extraction, the adaptive `HostBaseline`, the trained model, the allow/deny decision. |
| `redoubt-train` | Offline training pipeline that regenerates the shipped, baked-in model. |
| `redoubt-detect` | Detection depth: real `codesign` enrichment, MITRE ATT&CK rule engine, YARA (`--features yara`). |
| `redoubt-incident` | Correlates alerts + decisions into scored **incidents** with a specialist rationale + playbook trigger. |
| `redoubt-strategist` | On-device Tier-2 reasoning (ours, no cloud LLM): attack pattern, objective, priority, recommendations. |
| `redoubt-deception` | Active deception: plants credential honeytokens and raises a Critical `T1552` alert when the bait is touched. |
| `redoubt-selfdefense` | Protect the protector: tamper-detects Redoubt's own binary/LaunchAgent, flags force-kill restarts, and a ransomware mass-modification canary. |
| `redoubt-hunt` | Proactive hunting: sweeps the OS persistence surfaces for dormant footholds (T1543/T1547) and polls outbound connections for coarse C2/exfil beacons (T1071). |
| `redoubt-redteam` | Agent-vs-agent proving ground: an autonomous attacker vs. three defender architectures across 7 campaigns, incl. a closed-loop adaptive kill-chain. |
| `redoubt-cloud` | Outbound connector — speaks the same `Command`/`Response` protocol to a remote control plane (TCP, or TLS via `--features tls`). |
| `redoubt-ipc` | The command protocol (`Command`/`Response`) + local Unix-socket client. One contract, two transports. |
| `redoubt-respond` | The enforcing hand: guardrailed `kill` / autonomous response; quarantine / isolate next. |
| `redoubt-sensor-poll` | Phase-0 sensor: process launches (`sysinfo`) + file changes (FSEvents), no entitlement. |
| `redoubt-daemon` | `redoubtd` — wires sensor → detect → deception → brain → correlate → response → socket. |
| `redoubtctl` | The local CLI controller. |

Planned crate: `redoubt-sensor-esf` (real-time Endpoint Security — needs the $100 Apple
entitlement, deferred).

## Documentation

Start with [`docs/00-vision.md`](docs/00-vision.md), then the [decision brain
deep-dive](docs/02-decision-brain.md). Full index:

- [`00-vision.md`](docs/00-vision.md) — goal, north star, what "thinks like a specialist" means.
- [`01-architecture.md`](docs/01-architecture.md) — components and the one-protocol-two-transports design.
- [`02-decision-brain.md`](docs/02-decision-brain.md) — the star: features, baseline, fusion, thresholds.
- [`03-threat-model.md`](docs/03-threat-model.md) — attacker agents, MITRE ATT&CK macOS coverage, baseline poisoning.
- [`04-roadmap.md`](docs/04-roadmap.md) — phases and versions.
- [`05-command-protocol.md`](docs/05-command-protocol.md) — the agent↔controller contract.
- [`06-macos-esf-notes.md`](docs/06-macos-esf-notes.md) — entitlement, signing, SIP dev mode.
- [`07-local-install.md`](docs/07-local-install.md) — **run it free on your Mac** (LaunchAgent, monitor vs. enforce).
- [`08-packaging.md`](docs/08-packaging.md) — **install on macOS, Linux, or Windows 11**; the release/CI build pipeline.

## Build & test

```sh
cargo build --workspace
cargo test  --workspace
cargo clippy --workspace --all-targets
```

## License

MIT.
