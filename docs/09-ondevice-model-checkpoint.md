# Checkpoint — Redoubt Reasoner build

> **Living state file. Read this first when resuming in a new conversation.** Update it as each stage
> lands (check the boxes, append to the decisions log, bump the status line). Design lives in
> [`09-ondevice-model.md`](09-ondevice-model.md).

**Status:** ✅ **ALL STAGES COMPLETE (1–5).** The trained-from-scratch model is baked into the binary
and runs in the live daemon on every incident, its read surfaced in the strategist narrative (rules
remain the floor). Next work is optional: enrich the corpus with hand-authored/real data so the model
can be *promoted to primary* and exceed the bootstrap heuristic.
**Last updated:** 2026-07-11.
**Goal:** a from-scratch, on-device, tiny transformer that reasons over security incidents; ships in
the binary; never a cloud/pretrained/open-source model. See the design doc for full scope + honesty.

## How to resume (new conversation)

1. Read [`09-ondevice-model.md`](09-ondevice-model.md) (design) and this file (state).
2. Find the first unchecked box below — that's the next task.
3. `cargo build --workspace && cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
   must stay green after every stage (CI enforces it on macOS/Linux/Windows).
4. Keep the runtime free of ML-framework deps: training tooling stays in an optional crate/feature.

## Stage checklist

### Stage 0 — Design & checkpoint
- [x] Write design doc `docs/09-ondevice-model.md`
- [x] Write this checkpoint file
- [x] Wire both into the doc index (README + docs list) and add a memory pointer
- [x] Commit as a clean checkpoint  (`a550c66`)

### Stage 1 — Corpus (`redoubt-corpus`, pure Rust)  ✅
- [x] Create crate + register in workspace `Cargo.toml`
- [x] Serialization: `Incident -> context string`, `StrategicAssessment -> target string` (the DSL)
- [x] Enumerate technique-combination × severity × score × alert-count space (63×4×3×3 = 2268)
- [x] Label each via `redoubt_strategist::Strategist::assess()` (self-distillation)
- [x] Emit `crates/redoubt-reason/data/dataset.jsonl` + print stats + samples
- [x] Tests: round-trip serialize/parse; dataset non-empty; every target parses back to valid fields (5 tests)
- [x] Commit

### Stage 2 — Tokenizer (`redoubt-reason::tokenizer`)  ✅
- [x] Build word-level vocab from the corpus (reserved `<pad>`/`<unk>` first, rest sorted)
- [x] `encode(&str) -> Vec<u32>` / `decode(&[u32]) -> String`, round-trip tested
- [x] JSON save/load; deterministic build (5 tests)
- [x] Commit

### Stage 3 — Model architecture (`redoubt-reason::model`)  ✅
- [x] Config struct (n_layer, n_head, n_embd, block_size, vocab_size) + `num_params()`
- [x] Weight container (embeddings, per-block attn/mlp/ln, final ln) + flat/bytes round-trip
- [x] Pure-Rust forward pass (linear, softmax, layernorm, gelu, multi-head causal attention, tied head)
- [x] Unit tests incl. **causal-mask test** + determinism (5 tests)
- [x] Commit

### Stage 4 — Training (`redoubt-reason-train`, pure Rust, workspace member)  ✅
- DECISION: **hand-written trainer, not candle** — pure Rust, CI-testable, forward-parity guaranteed,
  no ML dep anywhere. Correctness assured via gradient checking. (User may still request candle.)
- [x] Training-time forward with cached activations; **parity test** vs. `Model::forward`
- [x] Full backward (CE+softmax, tied head, layernorm, linear, gelu, attention) + Adam
- [x] **Gradient-check test** (analytic vs. numerical, abs-or-rel criterion) — passes
- [x] Training loop: corpus+vocab, per-example Adam, next-token CE masked to the assessment span
- [x] Trained on the corpus; hold-out eval by greedy generation
- [x] Export → `redoubt-reason/models/reasoner.{bin,json}` + `vocab.json`
- [x] Commit weights + training report (below)

**Training report (2026-07-11):** config `n_layer=2, n_head=4, n_embd=64, block_size=45, vocab=70`,
**107,456 params (429 KB)**. 90/10 split of the 2268-example corpus, per-example Adam, lr 1e-3, 8
epochs. Train loss 0.70 → 0.0001; hold-out loss → 0.0001; **hold-out exact-match 226/226 = 100%**
(greedy generation reproduces the gold assessment on unseen contexts — it generalized the mapping,
not memorized). Deterministic; re-run `cargo run -p redoubt-reason-train --release -- 8`.

### Stage 5 — Inference + integration (`redoubt-reason` runtime)  ✅
- [x] `include_bytes!` the weights (+ `include_str!` config/vocab); `Reasoner::load()` (graceful None)
- [x] Shared `dsl` module = single source of truth for context serialization (corpus + runtime)
- [x] Greedy decoding + `Reasoner::read(&Incident) -> Option<ModelRead>` (grammar-checked parse)
- [x] `family_of` normalization so real incidents (T1547/T1053/sub-ids) stay in-vocabulary
- [x] Wired into `redoubt-strategist`: model runs on every incident, read appended to narrative,
      rules remain authoritative floor; `heuristic_only()` used by the corpus (no self-training)
- [x] Tests: reasoner loads from baked weights + reproduces honeytoken/persistence reads; strategist
      still green. Live demo: `cargo run -p redoubt-strategist --example reasoner_demo`
- [x] Daemon uses it automatically (holds `Strategist`, `strategy N` command)

## Crate map

| Crate | Role | Runtime? | ML dep? |
| --- | --- | --- | --- |
| `redoubt-corpus` | Stage 1 dataset generation (binary) | no (dev tool) | no |
| `redoubt-reason` | tokenizer + model + pure-Rust inference + baked weights | **yes** | **no** |
| `redoubt-reason-train` *(or feature)* | Stage 4 training | no (offline) | yes (candle/…) |

Artifacts live under `crates/redoubt-reason/{data,models}/`.

## Decisions log

- 2026-07-11 — User chose **from-scratch weights, no pretrained/open-source model**, accepting a
  narrow (non-chatbot) triage model. Purist ownership over general capability.
- 2026-07-11 — Design: decoder-only transformer, self-distill from heuristic strategist, hand-written
  Rust inference, weights baked in, Tier-2 only, heuristic kept as floor.
- OPEN — training framework (Stage 4): candle leading; user wants a heads-up before any hand-written-
  autograd route.
- 2026-07-11 — Stage 1 done. **Note for Stage 4:** the corpus is class-imbalanced (honeytoken/cred
  pattern ≈51%, p1 ≈85%) because it mirrors the strategist's precedence. Address with class weighting
  / resampling at training, and/or hand-authored enrichment of the rare patterns
  (obfuscated_dropped_payload had only 36 examples). Faithful to the teacher for now.

## Commands

```sh
cargo run -p redoubt-corpus                 # (Stage 1) regenerate the dataset
cargo run -p redoubt-reason-train           # (Stage 4) train + export weights   [when it exists]
cargo test  --workspace                     # keep green every stage
cargo clippy --workspace --all-targets -- -D warnings
```
