# 06 — macOS Endpoint Security notes

Practical notes for the Phase-1 jump from the entitlement-free polling sensor to a real-time
Endpoint Security (ES) client. Phase 0 needs none of this — it exists so there is something runnable
before clearing Apple's gates.

## There is no kernel driver on modern macOS

Apple deprecated kernel extensions (kexts). The supported mechanism for security tooling is a
**user-space System Extension** hosting an **Endpoint Security client** against
`EndpointSecurity.framework`. That system extension is our "driver" on macOS.

- ES is a C API → Rust consumes it via FFI. Community bindings exist (`endpointsecurity-rs`); we can
  use them or hand-roll the FFI over the framework with `objc2`/`core-foundation` for glue.
- The extension is a small signed bundle; the decision logic stays in Rust (`redoubt-brain`,
  `redoubt-sensor-esf`). Swift/Obj-C is only the thin hosting shim Apple requires.

## The entitlement gate (the real blocker)

A shipping ES client needs Apple's `com.apple.developer.endpoint-security.client` entitlement, which
**Apple must approve** — a paid Developer account plus a request with justification. Plan for
latency here; it is the main external dependency of Phase 1+.

Until it is granted, develop with a self-signed extension in developer mode:

```sh
systemextensionsctl developer on      # allow unnotarized/self-signed system extensions
# work on a dev machine or VM with SIP relaxed as needed for iteration
```

Document the exact SIP/signing steps for the dev machine here as they are worked out, so the setup
is reproducible.

## `AUTH` events block the OS — answer fast

ES delivers two event styles:

- **NOTIFY** — informational; the action already happened. (Phase 0's polling sensor is morally
  NOTIFY-only.)
- **AUTH** — the kernel is *waiting* for Redoubt to return allow/deny before the action proceeds.
  The whole operation is blocked until we answer, and a deadline miss auto-allows.

This is exactly why the hot-path brain is a compact Rust feature-vector model and never an LLM: the
budget is microseconds, and it must be deterministic — no GC/ARC stalls. `AUTH` is what turns a
brain `Deny` from advisory into an actual block (`ES_AUTH_RESULT_DENY`).

## Signing / notarization friction

- System extensions must be signed with the right entitlements and provisioning profile; distribution
  also wants notarization.
- On Apple Silicon every Mach-O must be at least ad-hoc signed to execute — a raw `cp` of a signed
  binary is killed on exec (`Killed: 9`). We hit this in the Phase-0 demo and ad-hoc sign the sample
  payload (`codesign -s - -f`), which is also what a realistic macOS payload does.

## Phase-1 subscription plan

Subscribe to `EXEC`, `FORK`, `OPEN`, and `MMAP` first:

- `EXEC` — real-time process creation with full argv, executable path, and code-signing status
  (retires polling's blind spot and the path-based provenance proxy).
- `OPEN` — file access for credential-store and persistence rules.
- `MMAP` / env inspection — `DYLD_INSERT_LIBRARIES` and dylib-injection detection.

Handle these as NOTIFY to enrich the brain first; graduate `EXEC` (and select `OPEN`s) to `AUTH`
once the verdict path is trusted enough to block.
