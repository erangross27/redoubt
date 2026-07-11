# 02 — The Decision Brain (the star)

Everything else in Redoubt exists to feed this crate or to carry out what it decides. The brain
takes an `Event`, turns it into a `Features` vector enriched by what it has learned about *this*
host, and returns a `Decision`: an allow/deny verdict, a 0–1 maliciousness score, a confidence, and
human-readable reasons.

```rust
let decision = brain.assess(&event);
// decision.verdict     → Allow | Deny
// decision.score       → 0.0 (benign) .. 1.0 (malicious)
// decision.confidence  → 0.0 .. 1.0, grows as the host baseline settles
// decision.reasons     → ["launched from a suspicious directory", ...]  the analyst's note
// decision.escalate    → true when the local brain is unsure → hand to Tier-2
// decision.source      → which tier decided (Fused in Phase 0)
```

## Why it is the star

A sensor is commodity; a rule list is commodity. The defensible core is a decision function that
is **adaptive**, **fast**, and **explainable** at the same time. Adaptivity makes it personal to the
endpoint (and unpredictable to an attacker); speed lets it live on the enforcement hot path;
explainability makes it tunable and trustworthy. Optimising one at the cost of the others is easy —
holding all three is the work.

## Pipeline

```
Event ──▶ features::extract(event, policy, baseline) ──▶ Features (7-dim)
                                                             │
                                              decide(rules ⊕ anomaly) ──▶ Decision
                                                             │
                                                    learn(event) ──▶ HostBaseline (persisted)
```

Extraction reads the current baseline (so a first-seen binary looks rare *now*), the decision is
made, then the event is folded into the baseline so the host keeps adapting. Extract-decide-learn
in that order matters: a program is judged against the host it is entering, then becomes part of
what "normal" means next time.

## The feature vector (`redoubt_core::Features`, `DIM = 7`)

A fixed-order numeric vector — order is stable so a trained model's weights line up later.

| Feature | Meaning |
| --- | --- |
| `from_suspicious_dir` | ran from a policy "suspicious" dir (`/tmp`, `~/Downloads`, …). |
| `unsigned_or_unknown` | provenance unknown. *Phase-0 proxy:* not under a trusted path prefix. Real signature check (Security.framework) replaces this in Phase 1. |
| `parent_is_downloader` | spawned by `curl`/`wget`/`osascript`/an interpreter — the `curl … \| sh` chain. |
| `path_rarity` | **the adaptive signal.** `1/(1+count)` of this exe on this host: 1.0 first sight, →0 as it recurs. |
| `name_entropy` | normalised Shannon entropy of the process name; random dropped payloads score high. |
| `launch_hour_norm` | hour-of-day, normalised — cheap time-of-day context. |
| `is_persistence_write` | writes a LaunchAgents/LaunchDaemons `.plist`. |

## The adaptive baseline (`HostBaseline`)

Small, serializable, and always learning:

- `path_counts` — how many times each executable has been seen here → drives `path_rarity`.
- `hour_histogram[24]` — launches per hour-of-day.
- `total_launches` — drives **confidence**: `clamp(total / 500, 0.05, 1.0)`. A fresh install says
  "I am only 5% sure what normal looks like here yet"; after ~500 launches it is fully settled.

It persists to `~/.redoubt/baseline.json` and reloads on start, so the brain keeps getting smarter
across restarts. This is the mechanism behind the "doubt": the boundary is a function of this host's
lived history, which an attacker cannot observe or replay.

### Learning is poisoning-hardened

Because the adaptive baseline *is* the differentiator, corrupting it is the sharpest attack — run a
malicious binary quietly and often until the baseline calls it normal. The `learn()` path resists
this on three fronts (see [threat model](03-threat-model.md) and the tests):

- **Trust-weighted.** Each launch is folded in weighted by the decision score it produced
  (`trust_weight`): benign counts fully, denied counts ~`0.05`. A flagged binary can't normalize
  itself — the suspicion is what blocks the erasure.
- **Rate-limited.** A path learns at most once per `LEARN_COOLDOWN_MS` (5 s); raw volume can't
  accelerate normalization.
- **Backfires.** Rapid relaunches of a still-rare path are counted and add a positive `poison_signal`
  — spamming *raises* the score. Verified live: a 12-launch burst stayed denied and rose 0.94→0.96.

## Decision fusion

Two independent signals combine:

- **Rule signal** — deterministic, explainable weights (suspicious dir `+0.45`, downloader parent
  `+0.40`, persistence write `+0.50`, unsigned `+0.15`), summed and capped at 1.0. This is the
  **explainable floor**: the scorer can never talk a known-bad pattern *down* below it.
- **Scorer signal** — the component the star provides:
  - **With the trained model loaded (default):** the model's learned probability over the full
    `Features` vector. `source = Model`, and the decision carries a `trained model … scored N`
    reason. The adaptive `path_rarity` is a model input, so it stays host-personal.
  - **Without a model:** a hand-tuned heuristic `0.75·path_rarity + 0.25·name_entropy`, damped ×0.4
    for trusted binaries. `source = Fused`. This keeps the brain working out of the box.

They fuse with **noisy-OR**: `score = 1 − (1 − rule)·(1 − scorer)`. Independent evidence combines
*toward* a block — two moderate signals (unsigned **and** from `/tmp`) cross the line even when no
single one is decisive — while a quiet, fully-learned host stays near zero. Linear averaging, which
we tried first, drowned strong signals; noisy-OR is the fix (see the tests).

## Thresholds

| Band | Verdict | Action |
| --- | --- | --- |
| `score ≥ 0.80` | `Deny` | block (advisory in Phase 0; enforced once ESF `AUTH` lands). |
| `0.45 ≤ score < 0.80` | `Allow` + `escalate` | let it run, flag for the Tier-2 strategist. |
| `score < 0.45` | `Allow` | consistent with the host baseline. |

In Phase 0 the polling sensor is observe-only, so a `Deny` is what the brain *would* enforce; the
decision, score, and reasons are all real. Phase 1's `AUTH` path turns the same verdict into an
actual block.

## The shipped model (built, today)

The star trains itself and rides along in the binary:

- **`redoubt-train`** builds a labeled dataset, fits the logistic-linear scorer by gradient descent,
  reports accuracy, and writes `redoubt-brain/models/redoubt-model.json`.
- That file is **committed and baked into the binary** via `include_str!` (`LinearModel::embedded`),
  so every install carries a working model — no download, no external inference runtime. A site can
  override it at runtime by dropping `~/.redoubt/model.json`.
- `LinearModel::validate` refuses a model whose `feature_names` don't match `Features::NAMES`, so a
  schema change can never silently score the wrong weights against the wrong inputs.

Run `cargo run -p redoubt-train` to regenerate it. The current model trains to ~95% on the synthetic
set; `redoubtctl status` shows which model is live (`model  redoubt-linear-v1`).

### On the training data (honest note)

Phase 0 has no real host telemetry, so training uses a **synthetic** dataset whose class-conditional
feature distributions encode domain knowledge (malicious → unsigned, from `/tmp`, downloader parent,
rare, high-entropy; benign → the opposite), with deliberate overlap so it isn't trivially separable.
It's a real, tested bootstrap model — and the *same pipeline* retrains on genuine `Event` telemetry
once the ESF sensor collects it. The generator is a seeded LCG, so the committed weights are
reproducible.

## Roadmap for the brain

- **Richer capacity when needed.** A `tract`/ONNX backend slots in behind the same `score` call if a
  linear model stops being enough — the `Decision` contract and everyone downstream are unaffected.
- **Online adaptation, hardened (built).** `learn()` is trust-weighted, rate-limited, and turns
  rapid familiarization into rising suspicion — see above. Still ahead: discount the low-confidence
  bootstrap window and add per-path decay caps for the fully-benign-looking case.
- **Tier-2 strategist.** Escalated cases go to an **on-device** small model (open-source, or one we
  build ourselves — never a paid cloud API) that reasons about the incident, writes the
  specialist-grade explanation, and proposes new rules/features. Always off the hot path.
