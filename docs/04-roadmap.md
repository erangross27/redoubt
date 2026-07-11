# 04 — Roadmap

Each phase is independently demoable. The brain leads; sensing and enforcement deepen around it.

## Phase 0 — Foundation + adaptive brain — v0.1 ✅ (no Apple entitlement)

- Cargo workspace, docs, private repo.
- `redoubt-brain`: rules + adaptive per-host baseline, noisy-OR fusion, persisted learning,
  allow/deny + confidence + reasons.
- `redoubt-sensor-poll`: process launches (`sysinfo`) + file changes (FSEvents).
- `redoubt-ipc`: the `Command`/`Response` protocol + local Unix socket.
- `redoubt-daemon` (`redoubtd`): sensor → brain → decision ring → socket.
- `redoubt-respond` + `redoubtctl`: kill a process over the socket.

**Done =** run `redoubtd`, trigger an unsigned launch from `/tmp`, watch the brain `DENY` it with
reasons (including the adaptive "rarely seen on this host" signal), and kill it via `redoubtctl`.
*Verified.*

### Phase 2b — the shipped, self-trained model — v0.1 ✅ (brought forward, since the brain is the star)

- `redoubt-brain::model` — a compact logistic-linear scorer over the `Features` vector, loaded on
  device, fused with the rules floor via noisy-OR (`source = Model`). Explains itself in decisions.
- `redoubt-train` — the offline pipeline: synthetic-but-grounded dataset → gradient descent → writes
  the committed model file. ~95% on the synthetic set; reproducible (seeded).
- The model is **baked into the binary** (`include_str!` / `LinearModel::embedded`) so it ships in
  the installer, with a runtime `~/.redoubt/model.json` override. Feature-schema validation guards
  against silent drift. **Verified** end-to-end: the shipped model drives a real `DENY`.

Still ahead for the model: retrain on real telemetry (needs Phase 1's sensor), a `tract`/ONNX
backend if linear capacity runs out, and poisoning-hardened online adaptation.

## Phase 1 — Real-time ESF sensor — v0.2 (entitlement / dev mode)

- `extension/`: thin macOS System Extension bundle (the only Swift/Obj-C in the project).
- `redoubt-sensor-esf`: handle ES `EXEC`/`FORK`/`OPEN`/`MMAP` in Rust; real code-signature checks
  replace the path proxy for `unsigned_or_unknown`.
- Handle `AUTH` events so a `Deny` becomes an actual block — the brain's verdict now enforces.
- Kick off the Apple `endpoint-security.client` entitlement request; document SIP-dev-mode workflow.

## Phase 2 — Detection depth — v0.3 ✅ (free — no entitlement)

- ✅ `redoubt-detect`: MITRE ATT&CK (macOS) rule engine — staging-dir execution (T1204),
  download-and-run (T1059), untrusted/invalid signature (T1553), obfuscated payload names (T1027),
  LaunchAgent/Daemon (T1543.001/.004) and cron/login-item (T1053/T1547) persistence.
- ✅ **Real code-signature enrichment via `codesign`** (Apple / Developer-ID / ad-hoc / unsigned /
  invalid) replacing the path heuristic — the brain now decides on true provenance, which killed the
  "every Homebrew binary looks unsigned" noise. Verified live.
- ✅ `yara-x` binary content scanning behind the `yara` feature (off by default — heavy dep; only
  scans suspect binaries). MITRE alerts surfaced via `redoubtctl alerts` and the `status` counter.
- Deferred to Phase 1 (needs ESF): TCC abuse, `DYLD_INSERT_LIBRARIES`/dylib injection, credential
  file-access — these need Endpoint Security signals the poll sensor can't see.

### Phase 2b — retrain & harden (extends the shipped model above)

- ✅ Baseline-poisoning hardening on the `learn()` path — trust-weighting, per-path rate limiting,
  and a rapid-familiarization tell that makes spamming backfire. *Verified live.*
- Retrain the shipped model on real `Event` telemetry once the ESF sensor collects it.
- Optional `tract`/ONNX backend behind the same `score` call if linear capacity runs out.
- Still ahead: low-confidence bootstrap discounting and per-path decay caps.

## Phase 3 — Response + incident correlation — v0.4 ✅ (free — no entitlement)

- ✅ `redoubt-incident`: folds alerts + brain decisions about the same subject into one scored
  **incident** with a distinct MITRE technique set and a plain-language **rationale** (the analyst's
  write-up). The brain's verdict is the dominant score driver; stacked techniques push borderline
  cases over. Exposed via `redoubtctl incidents` + a status counter.
- ✅ `redoubt-respond::quarantine_file`: moves a suspicious binary to `~/.redoubt/quarantine` and
  strips its exec bits (reversible, refuses system/Apple paths). Beyond kill.
- ✅ Guardrailed **auto-response playbook**: when an incident crosses the action threshold in
  enforce mode, redoubtd kills the process and quarantines the executable — same guardrails as any
  autonomous action. Verified live: a 3-technique `/tmp` dropper is scored 1.00, killed, and
  quarantined, with a written rationale.
- Deferred (needs privilege/entitlement): per-process network isolation (Network Extension / `pf`)
  — the LaunchAgent runs unprivileged, so true network isolation waits on Phase 1/root.

## Phase 4 — Cloud command & control — v0.5 → v1.0 ✅ connector built (free)

- ✅ `redoubt-cloud`: an **outbound** connector that dials the control plane and speaks the *same*
  `Command`/`Response` vocabulary as the local socket. The cloud sends `Command`s (status, kill,
  set-policy, …) and the agent replies + pushes periodic telemetry; the endpoint never listens
  inbound. Reconnects with exponential backoff. `serve()` is transport-generic — plain TCP and
  rustls TLS (the `tls` feature, pure-Rust `ring` backend) are the identical code path.
- ✅ Enrollment / fleet identity: a stable `AgentIdentity` minted and persisted on first connect,
  presented in the `Hello` frame. (Production: bind it to an mTLS client cert issued at enrollment.)
- ✅ Daemon integration: set `REDOUBT_CLOUD_ENDPOINT=host:port` and redoubtd dials out, wiring the
  cloud to its own command dispatch — so the cloud drives the identical engine the CLI does.
- ✅ Verified: a mock control plane over TCP drives the agent with `Status` and `Kill` and gets the
  matching replies plus the enrollment hello — one protocol, second transport, proven.
- Remaining for v1.0: a real control-plane service + mTLS PKI (client-cert enrollment), and a web
  dashboard speaking the protocol → a drop-in second controller alongside `redoubtctl`.

## Phase 5 — On-device strategist & active deception — v1.x

**Constraint: the strategist runs on-device — a small open-source model, or (better) one we build
and train ourselves. No paid cloud LLM API.** It stays free to run, self-owned, and never phones
out — the same stance as the rest of Redoubt.

- ✅ `redoubt-strategist`: an on-device, purpose-built reasoning engine (ours — no cloud LLM) that
  turns a correlated incident into a specialist assessment — named attack pattern, kill-chain stage,
  hypothesized objective, P1–P4 priority, narrative, recommended actions, and proposed new
  detections. Deterministic and explainable; `Strategist::assess` is a stable interface a small
  *local* model could later slot behind. Exposed via `redoubtctl strategy <id>`. Verified live: an
  auto-contained `/tmp` dropper is read as "Obfuscated dropped payload", P1, 100% confidence.
- ✅ Active deception (`redoubt-deception`): redoubtd plants a set of **credential honeytokens** —
  fake AWS keys, an SSH private key, a `.env`, a vault password — in `~/.redoubt/decoys`, then
  watches them. Nothing legitimate ever touches this bait, so any change is, by construction, a
  high-confidence signal; a red team can't tell which credential artifact on the host is the trap.
  A tampered decoy raises a **Critical T1552** alert that folds into a P1 incident. Self-write is
  suppressed by a planted-content baseline (the daemon never trips on its own plant, even through
  FSEvents' historical replay), and decoy paths are canonicalized so symlinked homes still match.
  **Verified live:** tampering with a planted decoy raises the alert and a 0.90 incident with no
  futile process action.
- ✅ Strategist now recognizes **T1552 credential access** as its own top pattern — a tripped
  honeytoken is read as P1 "Credential access — honeytoken tripped" at 90% confidence, with
  rotate-the-secrets / hunt-the-accessor guidance instead of a nonsensical "quarantine the decoy".
- **Honest scope (free / no entitlement):** FSEvents reports *changes* (write/create/tamper), not
  *reads*. So today's deception catches the **write side** — tampering, encryption (a ransomware
  canary), re-creation — for free. Pure credential *reads* (the classic exfil action) need Endpoint
  Security file-access events; the framework lights up the moment Phase 1's ESF sensor exists.
- (next) A small *local* open-source LLM (e.g. `candle` / a compact GGUF model like Qwen2.5-0.5B,
  Phi, TinyLlama) shipped in the install package to enrich the narrative behind the same interface.
