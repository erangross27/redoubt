# Product Hardening Implementation Checkpoint

**Checkpoint date:** 2026-07-13

**Working branch:** `agent/product-hardening-checkpoint`

**Starting commit:** `f3f9f85434ec` (`docs: add product hardening backlog`)

This is the durable restart point for the implementation backlog in
[`docs/10-product-hardening-tasks.md`](10-product-hardening-tasks.md). The checkpoint commit is the
commit that contains this file. The work deliberately stops before Apple Developer Program
membership is required.

## Resume objective

Continue taking Redoubt from a vertical-slice prototype to a verifiable endpoint security product.
First validate this branch on native CI runners and reconcile the documentation with the code. Then
continue the free platform, packaging, and independent-evaluation work. Defer Apple signing,
notarization, and Endpoint Security entitlement validation until membership is available.

## Implemented in this checkpoint

### 1. Control-plane and IPC security

- IPC protocol v2 carries command origin, controller identity, role, request ID, issue time, and
  expiry.
- Reader, responder, policy-administrator, and administrator roles are enforced per command.
- Release remote control requires mutual TLS. Plain TCP remains available only to tests.
- Endpoint identity is a persistent UUID stored atomically with owner-only permissions; corrupted
  identity fails closed.
- Remote request IDs are persisted and single-use, providing replay protection across restarts.
- Privileged commands produce durable audit records.
- Unix runtime directories and sockets use owner-only permissions and peer UID checks.
- Windows named pipes reject remote clients and apply an owner-and-SYSTEM ACL. This path still needs
  validation on a native Windows runner.
- Manual containment uses the same protected-process, protected-path, self-process, and live process
  identity checks as autonomous response.

Primary entry points:

- `crates/redoubt-ipc/src/lib.rs`
- `crates/redoubt-cloud/src/lib.rs`
- `crates/redoubt-cloud/src/identity.rs`
- `crates/redoubt-cloud/src/tls.rs`
- `crates/redoubt-daemon/src/main.rs`
- `crates/redoubt-daemon/src/state.rs`

### 2. Durable security state

- Added `redoubt-store`, a versioned SQLite store using WAL mode, full synchronization, foreign keys,
  and secure deletion.
- Persists events, decisions, alerts, incidents, assessments, response actions, audits, policy
  history, replay IDs, counters, settings, quarantine metadata, allow rules, and feedback.
- Observation event and decision writes are atomic.
- Database schema v3 includes tested migration from v1. Corrupt and newer-than-supported databases
  fail closed.
- Policy activation, history, and rollback are durable.
- Retention supports age, row-count, and database-size controls.
- JSON/CSV evidence exports and a redacted support bundle are available.
- Baseline files are atomic and owner-only; corrupt baselines fail closed instead of silently
  resetting.

Primary entry points:

- `crates/redoubt-store/src/lib.rs`
- `crates/redoubt-brain/src/lib.rs`
- `crates/redoubt-core/src/lib.rs`

### 3. Recovery and operator workflows

- Incident lifecycle commands: show, acknowledge, dismiss, contain, and reopen.
- Quarantine commands: list, show, restore, and delete.
- Quarantine metadata records a stable ID, hashes, source path, original mode, signer/signature, and
  related incident/decision IDs.
- Restore rejects path traversal, protected destinations, symlink parents, collisions, and hash
  mismatches, and restores files without executable bits.
- Scoped allow rules support file hash, signer, exact path, and parent-child relationships with
  optional expiry.
- Benign/malicious feedback is persisted and feeds incident lifecycle and learning.
- Adaptive baseline commands support inspection, freeze/unfreeze, reset, and rebuild.
- Enforcement pause expires automatically.
- Policy preview evaluates retained history with cloned frozen brains and does not mutate live state.
- Response actions record partial failures, and manual containment revalidates the current PID
  executable to avoid PID-reuse mistakes.

Primary entry points:

- `crates/redoubtctl/src/main.rs`
- `crates/redoubt-daemon/src/state.rs`
- `crates/redoubt-respond/src/lib.rs`
- `crates/redoubt-incident/src/lib.rs`

### 4. Diagnostics, supply chain, and release groundwork

- Added `redoubtctl doctor` with human and JSON output.
- Doctor checks daemon/CLI versions, IPC permissions, active sensor and coverage, model state,
  database integrity and a real persistence smoke write, baseline/quarantine health, disk space,
  platform tools, and optional cloud mTLS configuration.
- Install scripts run doctor as a post-install smoke test.
- GitHub Actions dependencies are pinned to exact commits.
- Local validation covers compilation, tests, and strict linting through `scripts/check-local.sh`.
- The dependency-audit, evaluation, red-team simulation, and native smoke-test definitions were
  initially exercised in GitHub Actions. Automatic GitHub CI was then removed at the user's request;
  this project is not using cloud CI while it remains an experimental fun project.
- Release workflow generates SHA-256 checksums, a CycloneDX SBOM, and build-provenance attestations.
- Added `SECURITY.md` and `deny.toml`.

The checkpoint's one GitHub CI run passed macOS, Ubuntu, and evaluation. Windows built and tested but
failed strict linting on four platform-conditional unused values. The dependency audit reported the
`rsa` timing advisory and unmaintained `bincode` and `rustls-pemfile` entries. Automatic CI and the
Release workflow are disabled at GitHub, and the CI workflow file is removed from this branch. These
findings remain local follow-up work; no cloud rerun is required.

### 5. Evaluation and platform parity groundwork

- Added `redoubt-eval`, which consumes labeled JSONL fixtures in cold or adaptive mode and reports a
  confusion matrix, true/false-positive rates, accuracy, decision latency percentiles, elapsed time,
  resident memory, misses, and dataset SHA-256.
- The bundled eight-case smoke corpus produced 80% true-positive rate, 0% false-positive rate, and
  87.5% accuracy. This is a regression fixture, not independent evidence of product efficacy.
- Windows enrichment queries Authenticode state and signer thumbprint.
- Linux enrichment queries package provenance and verification state through dpkg or rpm.
- Windows outbound-connection discovery and Windows/Linux native persistence hunting were added.
- Focused Windows cross-target checks for detection and hunting passed. Full Windows/Linux native
  runtime testing remains outstanding.

Primary entry points:

- `crates/redoubt-eval/src/main.rs`
- `evaluation/fixtures/smoke.jsonl`
- `crates/redoubt-detect/src/enrich.rs`
- `crates/redoubt-hunt/src/net.rs`
- `crates/redoubt-hunt/src/persistence.rs`

## Validation completed locally

On macOS, immediately before publication:

```text
cargo check --workspace                         PASS
cargo test --workspace                          PASS (119 tests)
cargo clippy --workspace --all-targets -- -D warnings
                                                  PASS
cargo test -p redoubt-core                      PASS
```

An isolated local daemon/CLI doctor smoke test also passed its hard checks. It correctly reported
warnings for the absence of a registered service and for an intentionally missing temporary watch
directory.

## Continue next without Apple membership

Use this order when work resumes:

1. Fix the four Windows-only lint findings locally, prune inactive vulnerable lockfile entries, and
   replace or explicitly assess the unmaintained PEM parser. Use a local Windows VM only when native
   behavior needs testing; do not re-enable automatic GitHub CI unless the user explicitly asks.
2. Publish a versioned macOS/Linux/Windows capability matrix and make `status`/`doctor` report every
   platform-specific degraded capability consistently.
3. Reconcile README, architecture, threat-model, command-protocol, roadmap, packaging, and website
   claims. Remove or qualify stale statements about protocol v1, polling latency, “nothing leaves the
   machine,” 7/7 proving-ground results, and 100% distilled-corpus accuracy.
4. Add native package and service integration tests on macOS, Windows, and Linux, including install,
   upgrade, response, quarantine restore, rollback, and uninstall.
5. Build an independent privacy-safe evaluation corpus and VM attack-emulation harness. Measure
   false positives, misses, containment, CPU, memory, disk, and battery over long-running sessions.
6. Design and implement the signed-update manifest and rollback-safe updater. Signing can use test
   keys until production certificates exist.
7. If desired before enrollment, scaffold the macOS Endpoint Security sensor interface and bounded
   authorization-decision contract behind a feature flag. Do not claim or ship real ESF prevention
   until the entitlement and signed System Extension are validated.
8. Build the fleet service only after the native endpoint and release paths pass the gates above.

## Apple-membership-gated work

The Apple Developer Program fee is required for the production Apple identity and entitlement work,
not for continuing ordinary implementation and tests. Defer these specific steps until membership is
available:

- Obtain Developer ID certificates and the Endpoint Security entitlement.
- Sign and notarize the macOS binaries and installer.
- Package, activate, upgrade, roll back, uninstall, and recover the signed System Extension.
- Validate real `EXEC`, `FORK`, `OPEN`, and `MMAP` Endpoint Security event ingestion.
- Validate real pre-execution `AUTH` decisions, latency budgets, timeout behavior, caching, and
  fail-safe policy under load.

## Known limitations at this checkpoint

- The current production sensor remains polling-based; it is not pre-execution prevention.
- The eight-case evaluation fixture is intentionally small and must not support public efficacy
  claims.
- Windows and Linux additions have compile/unit coverage but still require native runtime evidence.
- Release workflows, package signatures, and provenance have not yet been exercised by a published
  release.
- Native `.pkg`, `.msi`, `.deb`/`.rpm` packaging, a signed updater, and the fleet console are not
  implemented.
- Existing public and repository documentation contains stale or overbroad claims and must be
  reconciled before presenting this checkpoint as a finished product.

## Restart commands

```bash
git fetch origin
git switch agent/product-hardening-checkpoint
git pull --ff-only
./scripts/check-local.sh
```

If the branch has already been merged, switch to the repository's default branch and start from the
merge commit containing this checkpoint file.
