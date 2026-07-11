# 00 — Vision

## Goal

A macOS agent that observes everything security-relevant on the host in real time, **decides**
whether each action is malicious, and responds — kill, quarantine, isolate, alert — while being
remotely controllable from a web console.

The deciding is the product. Redoubt is not a log shipper with rules bolted on; it is a **Decision
Brain** with just enough sensing and enforcement around it to be useful.

## North star — autonomous defender vs. autonomous attacker

Offensive tooling is going agentic: attackers will point autonomous agents at a host and let them
probe, adapt, and pivot at machine speed. A defense that waits for a human SOC analyst has already
lost that race. Redoubt's answer is a defender that **reasons and acts on the endpoint itself**, at
machine speed, with a decision boundary the attacker cannot see in advance.

That last part is the whole idea behind the name. Redoubt's brain adapts to *this* host: it learns
what is normal here and scores everything against that personal baseline. Two Redoubt installs make
different calls because they have lived different lives. An attacker's agent cannot pre-compute the
verdict, cannot know which of its moves trips the wire — it must operate under permanent doubt.

## What "thinks like a cyber specialist" means (concretely, not magic)

1. **Observe** — a stream of OS events: process exec, file writes, (later) network, code signing.
2. **Enrich** — turn each event into features: provenance, path reputation, parent lineage,
   per-host rarity, name entropy, time-of-day.
3. **Decide** — the brain scores the event, fuses rule signals with the adaptive anomaly signal,
   and returns allow/deny + confidence + reasons.
4. **Respond** — act on the verdict (kill now; quarantine / isolate later) and explain why.
5. **Learn** — fold the observation into the host baseline so the boundary keeps personalising.
6. **Escalate** — hand genuinely ambiguous cases to a Tier-2 strategist — a **small model that runs
   on-device** (open-source, or one we build ourselves; never a paid cloud API) — that reasons about
   them off the hot path and can propose new rules or features.

## Design commitments

- **The brain is on-device and always runs.** No network round-trip is required to make a decision.
  The on-device strategist is an enhancement for hard cases, never a dependency for the common ones.
- **Fast enough for the hot path.** The eventual enforcement point is an Endpoint Security `AUTH`
  callback, which blocks the OS until Redoubt answers. That budget is microseconds — which is why
  the core is Rust and the hot-path brain is a compact feature-vector model, never an LLM.
- **Explainable by construction.** Every decision carries human-readable reasons. A verdict you
  cannot explain is a verdict you cannot trust or tune.
- **One control protocol.** The local CLI and the future web console drive the daemon through the
  exact same `Command`/`Response` types, so "controllable from the web" is true by construction.

## Non-goals (for now)

- Not a signature-only antivirus. Signatures are one weak feature among many.
- Not a cloud-dependent EDR. Redoubt must defend a laptop that is offline on a plane.
- Not a Swift application. Swift/Obj-C appears only as the thin System-Extension shim Apple forces;
  no decision logic lives there.
