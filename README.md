# Redoubt

**An autonomous, on-device endpoint defender for macOS — built around a Decision Brain.**

Redoubt watches everything security-relevant happening on a host, and for each event its
**Decision Brain** makes the call that matters: *allow or deny*. The brain is the star. Everything
else — sensors, protocol, responder — is plumbing that feeds it or carries out its verdict.

What makes the brain worth building:

- **It runs on-device and adapts.** It keeps a per-host baseline of what "normal" looks like *here*
  and folds every observation back in. A program that is routine on this Mac scores low; something
  never-seen and out-of-place scores high. Because that boundary is learned per endpoint, an
  attacker cannot pre-compute what Redoubt will flag — the uncertainty is the weapon (the *doubt* in
  Redoubt).
- **It is fast and explainable.** Phase 0 is a rules-plus-adaptive-baseline engine that returns a
  verdict, a score, a confidence, and human-readable reasons — the analyst's note — in microseconds.
  A self-trained model (loaded via `tract`) slots into the same contract in a later phase without
  changing anyone downstream.
- **It escalates, it doesn't guess.** Uncertain cases are flagged for a Tier-2 cloud strategist
  (an LLM) that reasons about the hard ones off the hot path. The local brain never blocks on it.

> Status: **Phase 0 (v0.1)** — a runnable vertical slice. Process + file sensing, the adaptive
> brain, a command socket, and a CLI that can inspect decisions and kill a process. No Apple
> entitlement required.

## Quick start

```sh
# Terminal A — start the daemon (sensor → brain → command socket)
cargo run -p redoubt-daemon

# Terminal B — talk to it
cargo run -p redoubtctl -- status
cargo run -p redoubtctl -- decisions --limit 20
cargo run -p redoubtctl -- policy get
```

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

## Workspace

| Crate | Role |
| --- | --- |
| `redoubt-core` | Shared vocabulary: `Event`, `Features`, `Decision`, `Policy`, `Verdict`. |
| **`redoubt-brain`** | **The star.** Feature extraction, the adaptive `HostBaseline`, the allow/deny decision. |
| `redoubt-ipc` | The command protocol (`Command`/`Response`) + local Unix-socket client. One contract, two transports. |
| `redoubt-respond` | The enforcing hand: `kill` today; quarantine / isolate later. |
| `redoubt-sensor-poll` | Phase-0 sensor: process launches (`sysinfo`) + file changes (FSEvents), no entitlement. |
| `redoubt-daemon` | `redoubtd` — wires sensor → brain → socket. |
| `redoubtctl` | The local CLI controller. |

Planned crates: `redoubt-sensor-esf` (real-time Endpoint Security), `redoubt-detect` (MITRE rule
engine + YARA), `redoubt-cloud` (outbound mTLS to the web console).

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

## Build & test

```sh
cargo build --workspace
cargo test  --workspace
cargo clippy --workspace --all-targets
```

## License

MIT.
