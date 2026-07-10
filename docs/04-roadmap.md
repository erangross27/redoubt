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

## Phase 1 — Real-time ESF sensor — v0.2 (entitlement / dev mode)

- `extension/`: thin macOS System Extension bundle (the only Swift/Obj-C in the project).
- `redoubt-sensor-esf`: handle ES `EXEC`/`FORK`/`OPEN`/`MMAP` in Rust; real code-signature checks
  replace the path proxy for `unsigned_or_unknown`.
- Handle `AUTH` events so a `Deny` becomes an actual block — the brain's verdict now enforces.
- Kick off the Apple `endpoint-security.client` entitlement request; document SIP-dev-mode workflow.

## Phase 2 — Detection depth — v0.3

- `redoubt-detect`: MITRE ATT&CK (macOS) rule engine — persistence, TCC abuse, dylib/`DYLD` injection,
  credential access, suspicious spawns.
- `yara-x` binary scanning; process-lineage and signature enrichment; richer behavioral baselining.

### Phase 2b — the shipped model (the brain grows up)

- Offline training pipeline in `training/`; export to ONNX; load on-device with `tract`.
- Model reads the same `Features`, returns the same `Decision` (`source = Model`); rules remain the
  explainable floor. Ships inside the installer — no external inference runtime.
- Baseline-poisoning hardening on the `learn()` path (trust-weighting, decay caps).

## Phase 3 — Response + incident correlation — v0.4

- Actions: quarantine file, network isolate (Network Extension / pf), alert — beyond kill.
- Fold events into scored **incidents** with a human-readable rationale and guardrailed
  auto-response playbooks.

## Phase 4 — Cloud command & control — v0.5 → v1.0

- `redoubt-cloud`: outbound mTLS; receives the same `Command`s (isolate, set-policy, kill), pushes
  telemetry/alerts. Enrollment + fleet identity.
- Web dashboard (any stack) speaking the protocol → a drop-in second controller alongside `redoubtctl`.

## Phase 5 — Tier-2 strategist & active deception — v1.x

- Cloud LLM triages escalated incidents, writes the specialist explanation, proposes rules/features.
- Active deception: honeytokens and decoys so a red team cannot tell which artifact is a trap —
  turning the defender's uncertainty advantage into the attacker's minefield.
