# Commercial Path Without Apple Developer Membership

**Decision record date:** 2026-07-17

**Repository state reviewed:** `agent/product-hardening-checkpoint` at `b73c74d`

**Purpose:** Preserve the commercial review so future work can resume without repeating the analysis
or spending development time before there is evidence of demand.

## Executive decision

Redoubt can be used commercially without paying for the Apple Developer Program. The recommended
starting point is **not** to sell it as a finished general-purpose antivirus. The strongest
zero-upfront path is to sell a small paid pilot or implementation service for Linux and Windows,
focused on developers and small teams running autonomous coding agents.

The open-source endpoint engine can remain free. Customers would pay for the outcome around it:

- installation and safe configuration;
- policy tuning for their machines and development workflow;
- incident review and understandable reports;
- managed detection and policy updates;
- onboarding and support; and
- eventually, a self-hosted team console.

Do not pay Apple or build a large commercial tier until a prospective customer demonstrates demand.
One paid pilot should finance later platform costs if macOS becomes important.

## Recommended commercial positioning

Avoid competing directly with established consumer antivirus products. That market requires deep
trust, independent efficacy evidence, code signing, polished installers, support capacity, and
continuous threat-research operations.

The more differentiated position is:

> **Redoubt is a local security guard and audit layer for developers and small teams running
> autonomous coding agents. It watches endpoint activity locally, records suspicious behavior,
> provides reversible containment, and does not require a cloud security account.**

This position fits the original product goal: a defensive agent that protects an endpoint from
malicious or compromised agents. It also fits Redoubt's existing strengths: local operation,
process and file observation, adaptive decisions, honeytokens, incident correlation, quarantine,
policy controls, evidence retention, and support export.

Redoubt must not currently promise that it can reliably attribute every action to Codex, Claude, or
another specific coding agent. Dedicated agent integrations or hooks may eventually improve
attribution, but they should be built only after customer validation.

## A concrete first offer

Test an offer similar to:

### Redoubt Agent Guard Pilot

- Install and configure Redoubt on up to three Linux or Windows workstations.
- Start in monitor mode and tune policy before enabling autonomous response.
- Review incidents and false positives with the customer.
- Deliver a short local security report and recommended policy.
- Include 30 days of setup support.
- Suggested price to test: **USD 199-499 per pilot**, depending on the amount of hands-on work.

This is a test price, not a researched final price. Its purpose is to discover whether anyone will
pay for the outcome. A lower introductory price is reasonable for the first design partner if that
customer provides detailed feedback and permits an anonymized case study.

The customer is paying for implementation, tuning, reporting, and support. They are not paying for
exclusive access to the MIT-licensed source code.

## Best initial customer profiles

Prioritize people who can tolerate a technical product and already feel the risk:

1. Small AI development companies using autonomous coding agents on real workstations.
2. Independent developers who give coding agents broad shell and filesystem access.
3. Security consultants who want a local endpoint-defense demonstration or assessment tool.
4. Linux workstation administrators who value local-only security and inspectability.
5. Small teams that cannot or do not want to deploy a large enterprise EDR platform.

Do not begin with ordinary nontechnical consumers. The current CLI, unsigned distribution, and
security-product support burden make that segment expensive to serve.

## What exists and is commercially useful

The reviewed hardening branch contains meaningful product foundations:

- a Rust workspace with cross-platform endpoint components;
- local process and file sensing;
- adaptive decisions and an embedded narrow on-device Reasoner;
- MITRE-oriented detections;
- incident correlation and response playbooks;
- reversible quarantine and guarded restore;
- scoped allow rules and operator feedback;
- durable SQLite evidence, policy history, audit history, and retention;
- human-readable and JSON diagnostics through `redoubtctl doctor`;
- JSON/CSV evidence export and a redacted support bundle;
- authenticated command roles, replay protection, and mTLS groundwork;
- Linux, Windows, and macOS per-user installer scripts; and
- a local-only verification path with no hosted CI.

During the commercial review immediately preceding this document, `./scripts/check-local.sh`
passed on the Mac: the workspace compiled, all **119 tests** passed, and strict Clippy completed
without warnings. This verifies the branch on the local Mac; it is not evidence of native Windows
or Linux runtime behavior.

## Why the project is not yet a finished paid security product

Several gaps prevent an honest general commercial launch today:

1. **The strongest code is not the released build.** The large hardening checkpoint is on
   `agent/product-hardening-checkpoint`. The public `v0.1.0` tag predates that checkpoint.
2. **The sensor is reactive.** Process observation uses a roughly 400 ms polling interval. It can
   kill or quarantine after observation, but it does not block execution before it starts and can
   miss short-lived activity.
3. **Evaluation is too small.** The eight-case smoke fixture is useful for regression testing but is
   not independent evidence of detection quality or a real-world false-positive rate.
4. **Native parity is incomplete.** Windows and Linux improvements have unit and compile evidence,
   but full native install, upgrade, runtime, response, rollback, and uninstall validation remains.
5. **Distribution trust is incomplete.** Current macOS and Windows packages are unsigned. Security
   software asking users to bypass operating-system warnings is difficult to sell credibly.
6. **There is no friendly operator interface.** The CLI is suitable for technical pilots, not a
   broad consumer launch.
7. **Some documentation claims are stronger than the evidence.** Claims such as autonomous action
   "in microseconds," general cross-platform parity, and the internal `7/7` proving ground need
   qualification. Model-scoring speed must be separated from sensor and response latency.
8. **Security support carries risk.** False positives, missed threats, destructive actions,
   quarantine recovery, vulnerability reporting, and updates require clear expectations and safe
   defaults.

The branch's durable technical limitations and next engineering steps are recorded in
`docs/11-product-hardening-checkpoint.md`. The broader engineering backlog is in
`docs/10-product-hardening-tasks.md`.

## License implications

Redoubt is published under the MIT License. The license permits anyone, including the maintainer and
third parties, to use, modify, redistribute, sublicense, and sell copies while preserving the
required copyright and license notice.

Consequences:

- The existing open-source code cannot be made commercially exclusive.
- Charging only for access to the existing binaries is a weak model because users can build them.
- It is still valid to charge for trusted builds, packaging, convenience, updates, support,
  implementation, training, warranties, or other services.
- A future console, hosted service, managed detection feed, or other separately developed component
  could use a different license if the copyright owner has the right to do so.
- A self-hosted paid console is attractive because customers can keep data local and the maintainer
  does not need to fund cloud infrastructure before revenue.

Git history at the time of review showed one author identity. Before changing the license of any
future component, recheck authorship, third-party contributions, and dependency licenses. This
document is a product strategy record, not legal advice.

## Platform strategy without the Apple fee

### Linux: start here

Linux is the simplest zero-fee commercial starting point. There is no platform developer
membership requirement for distributing a tarball or native package. It also has a technical user
base more willing to run and inspect an open-source endpoint tool.

Before charging for a packaged Linux product, validate on a real Linux machine or local VM:

- clean install and service startup;
- monitor-mode behavior and resource usage;
- persistence and outbound-connection hunts;
- incident creation and evidence export;
- quarantine, restore, and false-positive recovery;
- upgrade, rollback, and uninstall; and
- package provenance and capability reporting.

### Windows: possible without an upfront signing purchase

Windows binaries can technically be distributed unsigned, but SmartScreen and Smart App Control can
block or strongly discourage unknown unsigned applications. That is especially damaging for a new
security product.

Microsoft's current documentation says that developer registration is free and that Microsoft
Store distribution of an accepted MSIX includes Microsoft code signing. Redoubt's daemon,
Scheduled Task, CLI, and filesystem behavior still need to be checked against MSIX and Store
requirements; free signing is an option to investigate, not a guarantee that Redoubt will pass
certification unchanged.

Because Redoubt is MIT-licensed open source, SignPath Foundation may be another free Windows signing
route. Its eligibility and release-process rules must be reviewed carefully. Some of its free OSS
conditions would conflict with adding proprietary components to the signed package.

### macOS: defer trusted public distribution

Ordinary local development and source-based testing can continue without Apple membership. A
credible public macOS security product, however, needs Developer ID signing and notarization so
Gatekeeper can establish publisher identity and artifact integrity. Developer ID certificates are
limited to Apple Developer Program members.

Real Endpoint Security Framework monitoring also requires the
`com.apple.developer.endpoint-security.client` entitlement requested from Apple. This is the route
to real pre-execution authorization and file-access attribution.

Therefore:

- do not pay Apple merely to continue development;
- do not market the current Mac build as trusted pre-execution prevention;
- serve technical Mac testers only if they understand the unsigned/source-based workflow; and
- buy membership only after a customer or validated market need justifies it.

As checked on 2026-07-17, Apple listed membership at USD 99 per year. Verify the current price and
eligibility again before enrolling.

## Ranked commercial models

### 1. Paid pilots, integration, and support — recommended now

This requires no new platform infrastructure and can produce the first revenue fastest. It also
creates real-world telemetry and feedback needed to decide what the product should become.

### 2. Paid self-hosted team console — recommended only after a pilot

Organizations could pay for endpoint enrollment, status, policy assignment, incident review,
search, updates, and audit history while hosting the console themselves. This matches the existing
outbound connector and local-first position without forcing the maintainer to operate a cloud
service.

Do not build the console before validating that customers need multi-endpoint management.

### 3. Managed policies, detections, and supported builds

Keep the engine free but sell tested builds, curated policies, detection/model updates, onboarding,
and a response SLA. This becomes credible only after native validation and a repeatable update
process exist.

### 4. Commercial integration or OEM work

Security vendors, consultancies, or internal security teams might pay to embed Redoubt components,
adapt its decision engine, or build custom controls. The MIT license reduces licensing leverage, but
specialized engineering and support can still be valuable.

### 5. Donations and sponsorship — supplemental only

Sponsorship can support maintenance but should not be treated as a reliable commercial plan without
an existing user community.

### 6. Selling the unchanged binary — weak

It is legally possible to sell an MIT binary, but it provides little reason to pay when the same
source and release are free. A paid binary must add demonstrable convenience, trusted signing,
updates, support, or another service.

### 7. General consumer antivirus — do not pursue now

This path has the highest credibility, signing, evaluation, UI, support, and liability burden while
offering the weakest differentiation.

## Zero-upfront demand-validation plan

The purpose of this plan is to avoid spending tokens and months on unvalidated features.

1. Prepare a 60-90 second honest demonstration using monitor mode. Show suspicious activity,
   Redoubt's decision, an incident, and the local report. Do not claim independent efficacy.
2. Write one concise pilot offer using the wording in this document.
3. Contact 15-20 suitable prospects directly. Prioritize people already using autonomous coding
   agents with meaningful workstation access.
4. Ask what they currently fear, what evidence they need, whether local-only operation matters, and
   whether they would pay for a pilot.
5. Use a strict validation gate: **one paid pilot or three serious written commitments**.
6. If the gate is not met, stop commercial feature work and leave Redoubt as a useful open-source
   project.
7. If the gate is met, implement only what the first customer requires, beginning with native
   validation and safe monitoring rather than a broad roadmap.

Gumroad was identified as one possible zero-monthly-fee checkout for an Israeli seller. At review
time it charged a transaction fee only after a sale and documented Israeli bank payout support in
ILS. Fees, eligibility, tax handling, payout thresholds, and security-software policies can change;
verify them before creating an offer.

## Work authorized only after demand

If the validation gate succeeds, proceed in this order:

1. Decide whether to merge the hardening checkpoint into `main` and produce a new release baseline.
2. Correct README, website, roadmap, packaging, protocol, and threat-model claims to match code.
3. Validate the exact customer platform natively using local machines or VMs.
4. Produce a versioned platform capability matrix.
5. Test monitor mode, enforcement, quarantine recovery, upgrades, and uninstall end to end.
6. Add a clear activity/incident report for the pilot workflow.
7. Improve attribution for autonomous coding agents only if customers need it.
8. Add a minimal operator UI only after the CLI/report workflow proves insufficient.
9. Consider the self-hosted fleet console after multiple endpoints become a demonstrated problem.
10. Pay for Apple membership only when actual Mac demand covers the cost and justifies ESF work.

The existing technical hardening backlog should not be executed blindly as a commercial roadmap.
Customer evidence determines which items matter first.

## Stop conditions

Pause or abandon the commercial path if any of these remain true after outreach:

- no one will pay even for a small pilot;
- prospects see no meaningful difference from existing endpoint products;
- users will not tolerate the technical installation and there is no budget for packaging/UI work;
- false positives or missed short-lived activity make the pilot unsafe;
- native Windows/Linux behavior cannot be validated reliably; or
- the support burden is larger than the likely revenue.

Keeping Redoubt open source is still a valid outcome. It can serve as a portfolio project, research
platform, security demonstration, or foundation for paid consulting without becoming a mass-market
product.

## Current recommendation in one sentence

**Do not spend more development tokens or pay Apple now; first try to sell one small Linux/Windows
Redoubt Agent Guard pilot, then let verified customer demand choose the next feature.**

## External references checked for this review

- Apple Developer Program membership details:
  <https://developer.apple.com/programs/whats-included/>
- Apple Developer ID distribution:
  <https://developer.apple.com/developer-id/>
- Apple Endpoint Security client entitlement:
  <https://developer.apple.com/documentation/BundleResources/Entitlements/com.apple.developer.endpoint-security.client>
- Microsoft Windows code-signing options:
  <https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options>
- Microsoft Store developer registration:
  <https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/open-a-developer-account>
- SignPath Foundation free OSS signing:
  <https://signpath.org/>
- SignPath Foundation OSS conditions:
  <https://signpath.org/terms.html>
- Gumroad pricing:
  <https://gumroad.com/pricing>
- Gumroad payout documentation:
  <https://gumroad.com/help/article/13-getting-paid>

These external terms and prices are time-sensitive. Recheck them when the commercial experiment
actually begins.
