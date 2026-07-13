# 09 — The on-device reasoning model (from scratch, ours)

**Codename: the Redoubt Reasoner.** A small language model we design and train *from zero* on our own
security corpus, shipped inside the binary, running entirely on the endpoint. No pretrained weights
(not Llama/Qwen/Phi), no cloud API, no account, no per-inference cost. Every weight is ours.

This document is the durable design. Its companion [`09-ondevice-model-checkpoint.md`](09-ondevice-model-checkpoint.md)
tracks live build progress so the work survives across sessions — **read the checkpoint first when resuming.**

---

## Why we're building it

Today's `redoubt-strategist` is a hand-written heuristic knowledge base: it maps an incident's MITRE
technique combination to a named attack pattern, priority, objective, narrative, and recommended
actions. It's deterministic and auditable, but brittle — it only knows the combinations we coded, and
its narrative is template text.

The goal is to replace the *narrative and generalization* with a real generative model that learns
the mapping from data and generalizes to technique combinations we never explicitly wrote — while
keeping the heuristic as a guaranteed floor. It must run on a laptop with no budget, so it is small
and trained from scratch on a corpus we generate ourselves.

## Honest scope — what it is and isn't

- ✅ **A real, from-scratch transformer language model.** We define the architecture, initialize
  random weights, and train only on data we own.
- ✅ **On-device, tiny, free.** A few million parameters. Trains in minutes-to-hours on an Apple
  Silicon Mac; inference in milliseconds. Weights baked into the binary via `include_bytes!`, exactly
  like the existing linear model.
- ⚠️ **Narrow, not a chatbot.** It reasons about *security triage only* (incident → assessment). It is
  not a general assistant and will never be, at this size. That is the deliberate, honest tradeoff of
  from-scratch-on-a-budget — and it is the right tool for this one job.
- ⚠️ **"From scratch" = the model.** We use no pretrained *weights*. We do use open *tooling* to train
  (a Rust ML framework such as `candle`, or Python/MLX). Tooling is the workshop, not the product —
  the same way we use the Rust compiler, `serde`, and `tokio`. If we ever want the trainer itself
  hand-written (own autograd), that's a separate, larger effort tracked as an open decision.

## Where it fits — hot path vs. Tier-2

The architecture is unchanged. The fast decision engine (`redoubt-brain`) stays on the hot path,
returning allow/act/escalate in microseconds. **The Reasoner runs off the hot path, only on escalated
or correlated incidents** — the Tier-2 slot the strategist already occupies. Nothing on the hot path
slows down. The `Strategist::assess(&Incident) -> StrategicAssessment` interface stays stable; the
Reasoner slots in behind it with the heuristic as fallback.

---

## The pipeline

```
 Incident ──serialize──▶ tokens ──▶ [ from-scratch transformer ] ──▶ tokens ──parse──▶ StrategicAssessment
   (redoubt-core)         (redoubt-reason tokenizer)   (redoubt-reason)        (redoubt-core)
        ▲                                                                              │
        └────────────── heuristic Strategist = teacher (Stage 1) ─── + floor (Stage 5) ┘
```

### Stage 1 — Corpus  (`redoubt-corpus`, pure Rust, no ML)

Our own heuristic `Strategist` is the **teacher**. We:

1. Enumerate the meaningful input space — every combination of the strategist's technique signals
   (T1204 staging-exec, T1059 download-run, T1553 untrusted-sig, T1027 obfuscation,
   T1543/T1547/T1053 persistence, T1552 honeytoken/cred-access, YARA content-hit), crossed with
   severity buckets (info…critical), score buckets, and alert counts.
2. Build a synthetic `Incident` for each configuration.
3. Label it by calling `Strategist::assess()` — self-distillation from our own knowledge base. Zero
   external data.
4. Serialize each `{Incident → StrategicAssessment}` pair to the dataset format below.
5. (Later) enrich with hand-authored expert examples and paraphrases so the model generalizes beyond
   the heuristic's exact strings.

Output: `crates/redoubt-reason/data/dataset.jsonl` + summary stats.

**Serialization contract (the DSL the model learns):**

```
context:  <bos> INC tech: T1204 T1543 | sev: critical | alerts: 3 | score: 0.91 ASSESS
target:   pattern: dropper_persistence | stage: execution>persistence | obj: establish_foothold |
          prio: p1 | conf: 0.9 | actions: kill_process quarantine_binary hunt_similar <eos>
```

Fields are drawn from finite sets (patterns, stages, objectives, priorities, action verbs, confidence
buckets), which is what makes a tiny model reliable. The free-text `narrative` is **template-filled
from the predicted fields** in Phase A (deterministic, never hallucinated); model-generated narrative
is Phase B, once field prediction is solid.

### Stage 2 — Tokenizer  (`redoubt-reason::tokenizer`)

Our own tiny, deterministic vocabulary built from the corpus: special tokens (`<bos> <eos> <pad>
INC ASSESS |`), the finite field/technique/action tokens, and confidence/score bucket tokens.
Word-level to start (the DSL vocabulary is small — low hundreds of tokens). Emitted as
`crates/redoubt-reason/data/vocab.json`. Grows to sub-word only if/when Phase B narrative needs it.

### Stage 3 — Model architecture  (`redoubt-reason::model`)

A small decoder-only transformer (nanoGPT shape):

- token embedding + learned positional embedding
- N × { pre-LayerNorm, causal multi-head self-attention, pre-LayerNorm, MLP (GELU) } with residuals
- final LayerNorm + tied output projection to vocab logits

Starting hyperparameters (tune on the Mac): `n_layer≈4, n_head≈4, d_model≈128, block_size≈128`,
≈1–5M params. Small enough to train fast and to hand-write inference for.

### Stage 4 — Training  (offline, one-time; framework-assisted)

Random init → next-token cross-entropy on the corpus. AdamW, cosine LR, a few thousand steps. Runs on
the Mac (Metal). **Framework: `candle` (Rust, Metal) is the leading candidate** so training stays
in-repo and Rust-native; Python + MLX/PyTorch is the fallback. Training lives in an **optional** crate
/ feature so the runtime and default local verification never pull the framework. Export the trained
weights to a compact
little-endian binary blob (`redoubt-reason/models/reasoner.bin`) + a `reasoner.json` describing shape.

### Stage 5 — Rust inference + integration  (`redoubt-reason`, runtime)

- **Hand-written forward pass in pure Rust** (no runtime ML dependency) — small enough to be a few
  hundred lines. Weights loaded via `include_bytes!("models/reasoner.bin")`, baked into the binary.
- **Constrained decoding**: at each step, mask logits to only the tokens legal in the current DSL
  position, so the model can never emit an invalid technique/action/priority. This is what makes a
  tiny model production-safe.
- **Integration**: `redoubt-strategist` calls the Reasoner to produce the fields; the existing
  heuristic remains the guaranteed floor (if the Reasoner is absent, low-confidence, or produces an
  out-of-grammar result, fall back to today's output). Result: never worse than today, better on the
  cases the model generalizes.

---

## How this stays "ours"

- No pretrained weights, ever. Random init, trained only on our corpus.
- The corpus is generated from our own heuristic + our own MITRE vocabulary + (later) our own
  hand-authored expert data. No scraped or licensed dataset.
- Runtime has **no ML framework dependency** — a hand-written forward pass over baked-in weights, in
  the same spirit as the existing `include_str!` linear model.
- Fully on-device, offline, deterministic given fixed weights, auditable. Nothing leaves the host.

## Locked decisions

- From-scratch weights; no pretrained model. (User choice, 2026-07-11.)
- Decoder-only transformer, next-token objective, constrained decoding at inference.
- Heuristic strategist is both the Stage-1 teacher and the Stage-5 floor.
- Runtime inference hand-written in Rust; weights baked into the binary.
- Tier-2 only; hot path untouched.

## Open decisions (revisit at the stage noted)

- **Training framework** (Stage 4): `candle` (Rust/Metal) vs. Python+MLX vs. hand-written autograd.
  Leaning `candle`. User asked to be consulted if we go hand-written.
- **Narrative generation** (Phase B): template-from-fields first; model-generated narrative later.
- **Model size**: start ≈1–5M params; scale only if field accuracy demands it.
- **Crate layout for training**: optional feature vs. separate non-member crate (keep framework out of
  the runtime and default local verification either way).
