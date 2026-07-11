# 03 — Threat Model

## Who we are defending against

The forward-looking adversary is an **autonomous attacker agent**: offensive tooling that, once it
has a foothold, probes and adapts at machine speed without a human in the loop. It will enumerate
the host, try persistence, attempt privilege escalation and credential theft, and pivot — adjusting
its approach based on what does and doesn't get caught.

Two consequences shape Redoubt:

1. **Speed.** A human-paced response loses. Detection *and* the block must happen on-device, in the
   event's own critical path.
2. **Unpredictability as defense.** If the attacker can learn Redoubt's decision boundary, it will
   craft actions that stay just under it. The adaptive per-host baseline means the boundary is not a
   fixed, shippable artifact — it is a function of this host's history. The attacker operates under
   doubt about which move trips the wire.

## Assets

- Kernel/OS integrity and the code-signing trust chain.
- User credentials, keychains, TCC-protected data (camera, mic, disk, etc.).
- Persistence surfaces (LaunchAgents/Daemons, login items, cron, dylib insertion).
- Redoubt itself: its daemon, its command socket, and — critically — its learned baseline.

## MITRE ATT&CK (macOS) — coverage map

| Tactic | Technique (examples) | Phase-0 signal | Planned |
| --- | --- | --- | --- |
| Execution | `T1059` command/scripting; `curl \| sh` | ✅ downloader-parent rule + `from_suspicious_dir` | ESF `EXEC` args, script content |
| Execution | `T1204` user execution from staging dir | ✅ `exec_from_suspicious_dir` rule | — |
| Persistence | `T1543.001/.004` LaunchAgents/Daemons | ✅ `launch_item_persistence` rule (plist watch) **+ dormant-persistence sweep** — parses existing LaunchAgents/Daemons (XML+binary) and flags staging-dir targets / Apple-label masquerades (`redoubt-hunt`) | Linux/Windows surfaces |
| Persistence | `T1547` login items, `T1053` cron/at | ✅ `scheduled_or_login_persistence` rule | Phase 1 depth |
| Priv. Esc. | `T1548` sudo/setuid abuse | — | ESF + rule engine |
| Defense Evasion | `T1027` obfuscated/dropped payloads | ✅ `high_entropy_dropped_payload` + `name_entropy` + YARA content | more YARA rules |
| Defense Evasion | `T1553` subvert trust controls | ✅ **real `codesign` verdict** (`untrusted_signature` rule) | — |
| Credential Access | `T1555` keychains, `T1552` files | ✅ **honeytoken tripwire** — decoy credential files, **incl. non-colliding bait planted among real `~/.aws`/`~/.ssh`/`~/.kube` secrets**; tamper/encrypt → Critical `T1552` → P1 incident (`redoubt-deception`) | ESF file-*read* events (true exfil), keychain/TCC events |
| Injection | `T1055` `DYLD_INSERT_LIBRARIES`, dylib hijack | — | ESF env/`MMAP` events |
| C2 / Exfil | `T1071`, `T1041` | ✅ **coarse beacon hunt** — polls established outbound connections; flags an unknown process talking to a raw public IP on a non-standard port (`redoubt-hunt`) | Network Extension for per-flow bytes/JA3 (Phase 3) |

Phase 0 deliberately covers a narrow, high-signal slice end-to-end rather than a shallow bit of
everything. Each later phase deepens a column.

## Turning the tables: active deception

The doubt in "Redoubt" cuts both ways. Beyond *detecting* the adversary's moves, Redoubt plants
**honeytokens** — decoy credential files (fake cloud keys, an SSH key, a `.env`, a vault password) in
`~/.redoubt/decoys`. Nothing legitimate ever touches them, so any change is a near-certain-malicious
signal with no baseline to poison. An autonomous attacker enumerating the host for credentials now
faces its own minefield: every credential-looking artifact might be the tripwire, and it cannot tell
which. A tripped honeytoken raises a Critical `T1552` alert and a P1 "Credential access" incident the
strategist reads as *rotate the secrets, hunt the accessor* — not a payload to quarantine. Today this
catches the write side (tampering, ransomware encryption, re-creation) for free; pure credential
*reads* light up the same wire once Phase 1's ESF file-access sensor exists.

## Machine-speed probing — the polymorphic campaign

An autonomous attacker does not retry the *same* payload; it mutates. A single unsigned binary in an
ordinary directory with a plain name scores just under the block line, and an agent that has found
that gap will **rename its payload every attempt** to dodge any per-path defense — each drop looks
path-fresh, so a per-path poison tell never accumulates. The tell it cannot erase is the **novelty
rate**: many never-before-seen suspicious binaries in seconds is a campaign, however each one is
named. The brain keeps a short host-wide window of suspicious-novel launches and turns that rate into
a decaying "heightened alert" pressure, so the tail of a polymorphic burst is denied and the boundary
stays tight for a while after. Verified in the agent-vs-agent proving ground (`redoubt-redteam`): a
static classifier and a naive-adaptive design let all 10 stealth payloads through; Redoubt contained
the campaign from the third probe. *Honest limit (free):* a developer machine compiling and running
many fresh unsigned binaries in a burst can also raise this — it contributes graduated suspicion, not
a hard block, and the clean discriminator (build-tool vs. orphan/downloaded parent lineage) needs ESF
process events (Phase 1).

## Hunting what is already here — dormant footholds

The live sensor + brain judge events as they *happen*. But an attacker may have landed **before**
Redoubt was installed: a LaunchAgent that re-runs a payload every login, a beacon already
established. Nothing new launches, so the event stream is silent. The **proactive hunts**
(`redoubt-hunt`) sweep the host's standing state at start-up and on a slow timer:

- **Dormant-persistence sweep.** Parses every launchd persistence entry (XML *and* binary plists)
  in the LaunchAgents/Daemons directories and raises an alert on the two high-signal shapes: a
  program that runs from a world-writable staging directory (`/tmp`, `/Users/Shared`, …), and a
  `com.apple.*` label living outside `/System` (a masquerade). Deliberately tight to avoid flagging
  the many legitimate agents that point into `/Applications` or a hidden tool dir like `~/.local`.
  *Verified live:* two planted footholds were flagged Critical `T1543.001` at boot. *Honest limit:*
  provenance is a path heuristic, not a signature check; system daemon directories may need
  privilege to read (skipped, not failed); only macOS surfaces are swept today.
- **Coarse C2 / exfil hunt.** Enumerates established outbound connections and their owning process
  (`lsof` field-mode) and flags an unknown process holding a connection to a **raw public IP on a
  non-standard port** — the shape of a beacon. Loopback/private destinations and known clients
  (browsers, system services, dev tools) are silent. *Honest limit:* a **lead generator**, not a
  conviction — poll-time visibility (a short beacon between polls is missed), no payload inspection,
  and custom clients can match the shape; so it is **Medium** severity and names the process to
  triage rather than driving an autonomous kill. The clean discriminator (per-flow bytes, JA3) needs
  the network extension.

## Proving it end-to-end — the closed-loop attacker

Beyond the per-tactic campaigns, the proving ground (`redoubt-redteam`) runs a **closed-loop
adaptive kill-chain**: one autonomous agent that reads each verdict and pivots — obvious drop →
renamed under-threshold drops → polymorphic burst → (once blocked) credential theft → persistence →
disable-the-defender → ransomware → exfil. Against the incumbent-style architectures it is stopped
at the `/tmp` drop, then runs the entire remaining mission undetected (5/5 objectives). Against
Redoubt the campaign detector pushes it off code-execution at the third probe, and every pivot
thereafter trips a different wire — honeytoken, persistence sweep, self-defense, ransomware canary,
beacon hunt. Scoreboard: **Redoubt 7/7, incumbents 2/7.** This is the standing, repeatable evidence
that the defenses compose against an adversary that adapts, not just against fixed test cases.

## Attacks against Redoubt itself

- **Baseline poisoning.** The subtlest threat: an attacker who runs their tool quietly and often, or
  seeds lookalike entries, to teach the baseline that "malicious is normal here" and drive
  `path_rarity` down. **Mitigated in the brain today** — three complementary walls:
  - **Trust-weighted learning.** `Brain::learn` folds each launch into the baseline weighted by the
    decision score it produced (`trust_weight`): a benign launch counts at full weight; one in the
    escalate band is discounted; a denied one contributes only a `0.05` floor. The suspicion the
    attacker wants to erase is exactly what stops the erasure — a flagged binary never appreciably
    normalizes itself.
  - **Per-path rate limiting.** `HostBaseline::observe_launch` learns a given path at most once per
    `LEARN_COOLDOWN_MS` (5 s). Volume alone cannot accelerate normalization; it now takes wall-clock
    time, not a tight loop.
  - **Rapid-familiarization tell → the attack backfires.** Launches suppressed by the cooldown are
    counted; a still-rare path being relaunched rapidly adds a positive `poison_signal` to the
    score. Spamming *raises* suspicion instead of lowering it. *Verified live:* 12 rapid relaunches
    of an unsigned `/tmp` payload stayed denied and the score **rose** 0.94 → 0.96.

  The immutable **rules floor** remains underneath all of this: adaptation can never talk a
  known-bad pattern below what the rules assert. Still ahead: trust-discount the low-confidence
  bootstrap window, and per-path decay caps for the fully-benign-looking (full-weight) case.
- **Killing or blinding the daemon.** Disabling the defender is an autonomous attacker's *first*
  move. **Mitigated today** (`redoubt-selfdefense`, free): the LaunchAgent's `KeepAlive` auto-restarts
  a killed `redoubtd`; a run *sentinel* means an uncatchable `SIGKILL` is flagged on the next start as
  an unclean restart (T1489), while a graceful `SIGTERM`/Ctrl-C clears it (no false positive); and a
  15 s integrity heartbeat fingerprints our own binary + LaunchAgent, raising a Critical `T1562.001`
  if either is modified or deleted. *Verified live.* A privileged attacker can still escalate; ESF
  will further protect a future system extension.
- **Ransomware / mass encryption.** Scoring each process launch never sees a payload that simply
  rewrites thousands of files. A **ransomware canary** (`redoubt-selfdefense`) watches the *rate* of
  file modification and raises a Critical `T1486` on a burst. *Honest limit:* legitimate bulk work
  (`git checkout`, `npm install`) can also burst — the threshold sits well above ordinary use, and
  the clean per-process discriminator needs ESF (Phase 1). *Verified live.*
- **Socket abuse.** The command socket can kill processes and change policy. It lives under
  `~/.redoubt/` with owner-only intent; Phase 4 adds authentication for any non-local controller,
  and the endpoint never listens inbound from the internet.
- **Model extraction / evasion.** Even with the on-device model, the per-host baseline and the
  rules floor mean a globally-crafted evasion still faces a locally-shaped boundary.

## Honest limitations (Phase 0)

- **Polling misses short-lived processes.** A process that starts and exits inside one 400 ms
  sample can go unseen. This is precisely why Phase 1 moves to real-time ESF `EXEC` events.
- **Provenance is a path heuristic, not a signature check.** "Unsigned/unknown" is inferred from the
  executable's path prefix today; real code-signature verification arrives with ESF.
- **Deny is advisory in Phase 0.** The polling sensor observes; it cannot block. The verdict is real,
  the enforcement is not — yet.
