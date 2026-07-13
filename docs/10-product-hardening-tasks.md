# Product Hardening Backlog

This document captures the work to take Redoubt from a strong vertical-slice prototype toward a
defender that users can safely operate and trust. Work is ordered by dependency and product risk:
secure and preserve the control/evidence paths first, complete the operator workflow next, then
deepen prevention and fleet management.

## 1. Secure control plane and local IPC

**Goal:** Only an authenticated, authorized controller can inspect or change an endpoint, and every
privileged action uses the same safety guardrails.

- [ ] Remove or disable the plain-TCP cloud control path in release builds.
- [ ] Make TLS mandatory for every remote connection.
- [ ] Implement mTLS enrollment with a unique client certificate and securely generated endpoint
      identity.
- [ ] Validate certificate rotation, expiration, revocation, and failed-enrollment behavior.
- [ ] Add command authorization/RBAC for read, policy, response, and administrative operations.
- [ ] Add replay protection and command identifiers to remote commands.
- [ ] Record the controller identity, command, result, and timestamp for every privileged action.
- [ ] Restrict `~/.redoubt` and the Unix socket to the owning user; verify peer credentials where the
      operating system supports it.
- [ ] Apply an explicit owner-only DACL to the Windows named pipe.
- [ ] Route manual and cloud `Kill` commands through the protected-process, protected-path, and
      self-process guardrails used by autonomous response.
- [ ] Add adversarial tests for unauthorized socket access, forged cloud identity, command replay,
      and attempts to kill protected processes.
- [ ] Update the threat model and command-protocol documentation to describe the implemented trust
      boundary accurately.

**Done when:** Plaintext remote control is impossible, unauthorized local and remote controllers
are rejected, privileged commands are guardrailed, and successful and rejected commands leave an
audit record.

## 2. Persistent incidents, policies, and response audit log

**Goal:** Restarts and upgrades never erase security evidence or silently reset operator intent.

- [ ] Add a versioned local persistence layer, preferably SQLite in WAL mode.
- [ ] Persist alerts, decisions, incidents, assessments, response actions, and disposition changes.
- [ ] Persist the active policy and enforcement mode across clean and unclean restarts.
- [ ] Validate policies before activation, including score ranges, protected-process requirements,
      watch paths, enabled rules, and schema version.
- [ ] Add policy version history, rollback, and safe database/schema migrations.
- [ ] Persist counters or calculate status counters from retained records.
- [ ] Add configurable retention by age and size with safe defaults.
- [ ] Protect sensitive stored fields and enforce owner-only file permissions.
- [ ] Add JSON and CSV exports plus a redacted diagnostic/support bundle.
- [ ] Test crash recovery, corrupt/partial writes, migration, retention, rollback, and upgrade from
      the current baseline-only state.

**Done when:** Restarting or upgrading Redoubt preserves its policy, open incidents, evidence, and
response history, and operators can export or roll back data safely.

## 3. Quarantine restoration, allowlisting, and feedback

**Goal:** Autonomous actions are reversible, and users have a clear way to correct false positives
without weakening the whole defender.

- [ ] Store quarantine metadata: stable ID, original path, quarantine path, SHA-256, signature,
      timestamps, incident/decision IDs, and action result.
- [ ] Add `redoubtctl quarantine list`, `show`, `restore`, and `delete` commands.
- [ ] Refuse unsafe restore destinations and handle collisions explicitly.
- [ ] Add incident `show`, `acknowledge`, `dismiss`, `contain`, and `reopen` commands with required
      operator reasons where appropriate.
- [ ] Add scoped allow rules for file hash, signer, exact path, and parent-child relationship.
- [ ] Add explicit malicious/benign feedback and define how each choice affects future learning.
- [ ] Add commands to inspect, freeze, reset, and rebuild the adaptive baseline.
- [ ] Add a temporary enforcement pause with an automatic expiry.
- [ ] Add a policy-preview/dry-run command against retained history.
- [ ] Audit every restore, delete, allow, dismiss, and learning change.
- [ ] Test malicious restore paths, stale PIDs, renamed/replaced binaries, allow-rule precedence, and
      rollback after partial response failure.

**Done when:** An operator can understand and reverse every containment action, resolve incidents,
and tune a specific false positive without globally disabling protection.

## 4. Signed distribution and `doctor`

**Goal:** Users can verify what they install and immediately know whether Redoubt is operating with
the expected coverage.

### Trusted distribution

- [ ] Sign and notarize macOS binaries/installers.
- [ ] Sign Windows binaries/installers with Authenticode.
- [ ] Produce native packages where appropriate (`.pkg`, `.msi`, `.deb`/`.rpm` or AppImage).
- [ ] Publish SHA-256 checksums for every release artifact.
- [ ] Generate an SBOM and build-provenance attestation for each release.
- [x] Keep hosted CI and GitHub Actions absent; enforce the policy with repository and agent hooks.
- [ ] Add dependency vulnerability, license, and policy checks to `scripts/check-local.sh`
      (`cargo-audit`/`cargo-deny` or equivalent).
- [ ] Design a signed update manifest and a rollback-safe automatic updater.
- [ ] Add `SECURITY.md` with a vulnerability-reporting process.

### Health diagnostics

- [ ] Add `redoubtctl doctor` with human-readable and JSON output.
- [ ] Check daemon/service health, versions, IPC permissions, enforcement mode, and model integrity.
- [ ] Report the active sensor, polling interval, watched/unwatched paths, and missing OS capabilities.
- [ ] Check required platform tools such as `codesign`, `lsof`, service managers, and their permissions.
- [ ] Verify baseline/database writability, available disk space, quarantine health, and recent
      successful persistence.
- [ ] Report cloud enrollment/TLS status without exposing secrets.
- [ ] Provide concrete remediation for every failed check.
- [ ] Run a safe post-install smoke test and surface the result to the installer.

**Done when:** Release artifacts are verifiable and attributable, and a new user can run one command
to confirm what is working, degraded, or unavailable on the endpoint.

## 5. Real-world evaluation and platform parity

**Goal:** Product claims are backed by reproducible measurements on realistic benign and malicious
activity, with honest capability reporting for each operating system.

### Evaluation

- [ ] Define metrics: detection/response latency distributions, missed-process rate, false-positive
      rate, campaign containment rate, CPU, memory, disk, and battery impact.
- [ ] Build a privacy-safe dogfooding workflow and collect representative benign endpoint activity.
- [ ] Evaluate on an independent benign/malicious corpus, not only the self-distilled training corpus.
- [ ] Add realistic process execution and attack emulation in VMs alongside the current in-process
      event simulation.
- [ ] Separate model-quality, sensor-coverage, detection, and response measurements.
- [ ] Test cold-start behavior, long-running baseline drift, poisoning, upgrades, and offline use.
- [ ] Publish the methodology, dataset limitations, raw summary results, and reproducible commands.
- [ ] Qualify the `7/7` proving-ground and `100%` distilled-corpus results wherever they are shown.

### Platform parity

- [ ] Publish a versioned macOS/Linux/Windows capability matrix.
- [ ] Add Windows Authenticode verification.
- [ ] Add Linux package/repository provenance where available.
- [ ] Implement Windows outbound-connection enumeration and test it on native runners.
- [ ] Expand persistence hunting for Windows registry/tasks/services and Linux services/cron/shell
      initialization surfaces.
- [ ] Add native integration tests for installers, services, sensors, response, and upgrades on all
      supported platforms.
- [ ] Make status and `doctor` clearly identify platform-specific degraded capabilities.

**Done when:** Published claims can be reproduced, resource and false-positive costs are known, and
users can see exactly which protections exist on their platform.

## 6. ESF prevention and fleet console

This work begins after the preceding trust, evidence, recovery, distribution, and evaluation
foundations are in place.

### ESF prevention

- [ ] Obtain the Apple Endpoint Security entitlement and establish signed System Extension packaging.
- [ ] Implement real-time `EXEC`, `FORK`, `OPEN`, and `MMAP` event ingestion.
- [ ] Implement `AUTH` decisions with strict latency budgets, timeouts, caching, and fail-safe policy.
- [ ] Keep the hot-path decision engine bounded; move enrichment and Reasoner work off the callback.
- [ ] Add process lineage and file-access attribution to incidents and honeytoken detections.
- [ ] Measure callback latency and system impact under process/file-event load.
- [ ] Design safe extension activation, upgrade, rollback, uninstall, and recovery flows.

### Fleet console

- [ ] Build the control-plane service on the authenticated, versioned protocol from task 1.
- [ ] Add secure organization/endpoint enrollment and certificate lifecycle management.
- [ ] Add RBAC, tenant isolation, immutable audit logs, and approval workflows for destructive actions.
- [ ] Add endpoint inventory, health/degraded status, incidents, search, and response history.
- [ ] Add versioned policy assignment, staged rollout, preview, rollback, and drift reporting.
- [ ] Add managed rule/model/update rollout with signatures and gradual deployment rings.
- [ ] Define telemetry minimization, retention, regional storage, deletion, and privacy controls.
- [ ] Ensure an offline endpoint continues protecting itself and reconciles safely after reconnecting.

**Done when:** macOS can prevent selected actions before execution within a measured safe latency
budget, and authenticated fleet operators can manage endpoints without weakening local autonomy.

## Messaging and documentation corrections to make alongside the work

- [ ] Distinguish microsecond model scoring from the current 400 ms polling/detect-and-kill path.
- [ ] Replace or label the website's illustrative `redoubtctl decisions` terminal output.
- [ ] Change “nothing ever leaves the machine” to “local-only by default; optional fleet telemetry.”
- [ ] Describe the current proving ground as an internal simulation rather than independent proof.
- [ ] Label distilled-corpus accuracy separately from independent real-world evaluation.
- [ ] Provide direct per-platform release links, checksum instructions, and first-run steps on the site.
- [ ] Reconcile stale roadmap, threat-model, protocol, README, and website capability statements.
