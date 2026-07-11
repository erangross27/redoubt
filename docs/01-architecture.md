# 01 — Architecture

## The shape

```
   Web console          ┌──────────────────────── redoubtd (Rust daemon) ────────────────────────┐
   (any stack, later)   │                                                                         │
        │  commands     │   ┌─────────┐     ┌───────────────────────┐     ┌──────────┐            │
        │  + telemetry  │   │ Sensors │ ──▶ │   DECISION BRAIN      │ ──▶ │ Response │            │
        ▼               │   │ poll /  │ ev  │  features → baseline  │  v  │ kill /   │            │
  ┌────────────┐  mTLS  │   │ ESF     │     │  → allow/deny + why   │     │ quarant. │            │
  │ cloud      │ ◀──────┼── └─────────┘     └───────────┬───────────┘     └──────────┘            │
  │ connector  │  (out) │                     escalate  │ (uncertain)                             │
  │ (outbound) │        │                               ▼                                         │
  └────────────┘        │                 Tier-2 strategist (on-device small model, off hot path)  │
                        │   ┌───────────────────────────────────────────────────────────────┐    │
                        │   │  IPC / command bus  —  ONE protocol (Command / Response)        │    │
                        │   └───────────────────────────────┬───────────────────────────────┘    │
                        └───────────────────────────────────┼────────────────────────────────────┘
                                                             │ Unix domain socket (local)
                                                        ┌────▼──────┐
                                                        │ redoubtctl │  (CLI)
                                                        └───────────┘
```

The brain sits dead center. Sensors feed it events; it emits decisions; the responder enforces
them. Both the local CLI and the future cloud console reach it through the same command bus.

## Components (and which exist today)

| Component | Crate | Status |
| --- | --- | --- |
| Shared vocabulary | `redoubt-core` | ✅ built |
| **Decision Brain** | `redoubt-brain` | ✅ built (rules + adaptive baseline) |
| Command protocol + local socket | `redoubt-ipc` | ✅ built |
| Responder (kill) | `redoubt-respond` | ✅ built |
| Poll sensor (process + file) | `redoubt-sensor-poll` | ✅ built |
| Daemon orchestrator | `redoubt-daemon` (`redoubtd`) | ✅ built |
| CLI controller | `redoubtctl` | ✅ built |
| MITRE rule engine + signature enrichment + YARA | `redoubt-detect` | ✅ built |
| Model training pipeline | `redoubt-train` | ✅ built |
| Real-time ESF sensor | `redoubt-sensor-esf` | ⏳ Phase 1 (needs $100 Apple entitlement) |
| Outbound cloud connector | `redoubt-cloud` | ⏳ Phase 4 |

## Data flow (Phase 0)

1. `redoubt-sensor-poll` samples the process table every 400 ms (`sysinfo`) and watches persistence
   directories (FSEvents via `notify`). New processes and file create/modify become `Event`s on a
   tokio channel.
2. `redoubtd`'s event loop pulls each `Event`, calls `Brain::assess(&event)`, and records the
   returned `Decision` in a ring buffer. The brain folds the event into its `HostBaseline` as it
   goes (online learning), and the baseline is persisted to `~/.redoubt/baseline.json`.
3. `redoubtd` serves a Unix socket at `~/.redoubt/redoubtd.sock`. Controllers send `Command`s and
   get `Response`s: `Status`, `Decisions`, `GetPolicy`, `SetPolicy`, `Kill`.
4. `redoubtctl` is a thin controller over that protocol — it holds no Redoubt logic itself.

## The key principle — one protocol, two transports

`redoubt-ipc` defines `Command` and `Response` once. Today the local `Client` speaks them over a
Unix domain socket. In Phase 4 the `redoubt-cloud` connector will pipe the **identical** messages
over an outbound mTLS link to the web backend. The daemon's dispatch code never sees a socket or a
TLS session — only the enum. Consequences:

- "Receive commands from a remote web control plane" is satisfied structurally, not with a second
  code path that can drift.
- The web console can be written in any language; it only has to speak the JSON wire form.
- Enforcement stays local: the endpoint dials *out* to the cloud and subscribes for commands. It
  never opens an inbound internet-facing port — that would be new attack surface on the very host
  we are defending.

## Why Rust

The eventual hot path is an Endpoint Security `AUTH` handler. While it deliberates, the OS is
blocked waiting for allow/deny. That demands deterministic, low-latency execution with no GC or ARC
pauses. Rust also gives us memory safety on code that parses hostile input and runs at high
privilege — exactly where C would be a liability.

## Runtime layout

```
~/.redoubt/
├── redoubtd.sock      # command socket (removed on clean shutdown)
└── baseline.json      # the brain's learned per-host baseline (persisted, survives restarts)
```
