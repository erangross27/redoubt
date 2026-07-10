# 05 — Command Protocol

The contract every controller speaks to the daemon. Defined once in `redoubt-ipc`; driven today by
`redoubtctl` over a Unix socket, and later by the cloud connector over mTLS — the *same* types, a
different transport. `PROTOCOL_VERSION = 1`.

## Transport & framing

- **Local (now):** Unix domain socket at `~/.redoubt/redoubtd.sock`.
- **Cloud (Phase 4):** outbound mTLS to the web backend; the endpoint never listens inbound.
- **Framing:** newline-delimited JSON — one message per line. Human-readable, `nc`-debuggable,
  trivial to reimplement in another language. Swappable for protobuf later without changing the
  `Command`/`Response` shapes.

## Commands (controller → daemon)

Internally tagged on `cmd`:

| Command | JSON | Reply |
| --- | --- | --- |
| Status | `{"cmd":"status"}` | `Status` |
| Get policy | `{"cmd":"get_policy"}` | `Policy` |
| Set policy | `{"cmd":"set_policy", ...Policy}` | `Ok` |
| Recent decisions | `{"cmd":"decisions","limit":20}` | `Decisions` |
| Kill a process | `{"cmd":"kill","pid":1234}` | `Killed` / `Error` |

## Responses (daemon → controller)

Adjacently tagged: `{"reply": <variant>, "data": <payload>}`. Adjacent rather than internal tagging
because payloads like `Decisions` (an array) and `Error` (a string) cannot carry an injected tag
field — a subtle bug we hit and now guard with a round-trip test.

| Reply | `data` |
| --- | --- |
| `status` | `StatusReport` — version, uptime, counters, `baseline_total_launches`, `baseline_confidence`. |
| `policy` | the active `Policy`. |
| `decisions` | array of `Decision` (verdict, score, confidence, reasons, source, escalate, pid). |
| `killed` | `{ "pid": 1234 }`. |
| `ok` | absent (unit). |
| `error` | human-readable string; the command was understood but failed. |

## Example (raw wire)

```
→ {"cmd":"status"}
← {"reply":"status","data":{"protocol_version":1,"agent_version":"0.1.0","uptime_ms":7000,
    "sensor":"poll","events_seen":6,"decisions_made":6,"denies":1,"escalations":1,
    "baseline_total_launches":6,"baseline_confidence":0.05}}

→ {"cmd":"kill","pid":23081}
← {"reply":"killed","data":{"pid":23081}}
```

## Design notes

- **One protocol, two transports** is the reason "controllable from the web" needs no second code
  path. `redoubtd`'s dispatch matches on `Command`; it never sees the socket or the TLS session.
- **`redoubtctl` holds no logic.** Each subcommand is exactly one `Command`; the reply is formatted
  for a human. Anything the CLI can do, the cloud console can do, by construction.
- **Kill is the template action.** It is the command→action path a verdict drives. Quarantine and
  isolate (Phase 3) extend `Command`/`Response` the same way, and every controller gets them for free.
- **Authentication.** The local socket relies on filesystem permissions under `~/.redoubt/`. Any
  non-local controller (Phase 4) authenticates via mTLS client identity established at enrollment.
