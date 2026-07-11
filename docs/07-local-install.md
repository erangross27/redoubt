# 07 — Running Redoubt locally (free, no Apple Developer account)

Redoubt runs on your Mac today with **no Apple Developer account, no entitlement, and no payment.**
Phase 0 uses only entitlement-free facilities (process polling, FSEvents, `kill(2)`), so you get a
real, always-on, autonomous local defender — it just can't *pre-block* an exec the way a future
Endpoint Security build will. What it can do now:

- watch process launches and persistence-file writes,
- decide allow/deny with the shipped trained model + adaptive per-host baseline,
- and — in enforce mode — **autonomously kill** a process it confidently denies (detect-and-kill).

## Install as a background service

```sh
./dist/install.sh              # MONITOR mode: observe + decide, never act (safe default)
./dist/install.sh --enforce    # ENFORCE mode: brain autonomously kills confident denials
```

This builds release binaries, installs `redoubtd` + `redoubtctl` to `~/.local/bin`, and registers a
per-user **LaunchAgent** (`~/Library/LaunchAgents/com.redoubt.redoubtd.plist`) that starts Redoubt
at login and restarts it if it ever exits. It runs entirely in your user session — no `sudo`,
nothing outside your home directory. Re-run `install.sh` any time to upgrade to the latest build.

## Drive it

```sh
redoubtctl status                 # health + which model is live + mode + auto-kills
redoubtctl decisions --limit 20   # the brain's recent allow/deny calls, with reasons
redoubtctl mode                   # show enforcement mode
redoubtctl mode enforce           # flip to autonomous-kill at runtime
redoubtctl mode monitor           # back to advisory-only
tail -f ~/.redoubt/redoubtd.log   # live daemon log (DENY / AUTONOMOUS KILL lines)
```

## Monitor vs. enforce

| Mode | What the brain does on a `Deny` | When to use |
| --- | --- | --- |
| **monitor** (default) | Logs it, surfaces it in `decisions`. Never touches the process. | Getting comfortable; letting the baseline learn your host. |
| **enforce** | Autonomously `kill`s the process if `score ≥ auto_response_min_score` (0.90) — subject to guardrails. | Once you trust its calls on your machine. |

**Guardrails on autonomous kill** (in `redoubt-respond`): only on a `Deny` above the score gate;
never `redoubtd`/`redoubtctl` itself, never `launchd`/`kernel_task`/`WindowServer`/`loginwindow`,
never a `/System/`, `/usr/lib/`, or `/sbin/` binary, never pid ≤ 1. Anything unclear is skipped and
logged. The immutable rules floor still applies underneath the model.

Start in monitor for a day or two so the adaptive baseline settles on what's normal for *your*
machine (`redoubtctl status` shows growing confidence), then flip to enforce.

## Try it

```sh
# A realistic "dropped payload": unsigned provenance, run from /tmp (ad-hoc signed so arm64 lets
# it exec at all — which is what real macOS malware does too).
cp /bin/sleep /tmp/redoubt-demo && codesign -s - -f /tmp/redoubt-demo
/tmp/redoubt-demo 30 &

redoubtctl decisions --limit 3    # → [DENY] with reasons incl. the model score
# In enforce mode the process is gone within ~1s; the log shows "AUTONOMOUS KILL".
```

## Uninstall

```sh
./dist/uninstall.sh            # stop + remove service and binaries (keeps the learned baseline)
./dist/uninstall.sh --purge    # also delete ~/.redoubt (baseline, logs)
```

## Honest limits while free (no entitlement)

- **Reactive, not pre-emptive.** The polling sensor sees a process ~400 ms after it starts, so
  enforce mode is detect-and-kill, not block-before-exec. A process that starts *and* exits inside
  that window can be missed. Real-time `EXEC` + true `AUTH` blocking need the Endpoint Security
  entitlement (a paid Apple Developer account) — that's Phase 1, and nothing here depends on it.
- **Provenance is a path heuristic**, not a code-signature check, until Phase 1.
- **Policy isn't persisted** across daemon restarts yet; enforce mode is set at install time via the
  LaunchAgent (`--enforce`) or at runtime with `redoubtctl mode`. A login/restart returns to the
  installed default.
