# Transport modes: acceptance thresholds

Registered 2026-12-24, before any benchmark of this feature was run. A
threshold is not changed after a measurement; a missed one is reported as
missed.

## Correctness (every run, no tolerance)

| Id | Requirement |
|---|---|
| C1 | `dds` and `direct` never start a relay process, on either machine, whether they succeed or fail |
| C2 | `relay` never ends as a DDS connection |
| C3 | A connection that already works in the user's own environment is reported as native in `dds` mode; no environment file, variable, process or setting of the user differs afterwards |
| C4 | Each injected fault is named by its expected cause, on the expected side |
| C5 | Every fault listed as recoverable ends with messages in both directions, confirmed by `ros2` itself, with the relay off |
| C6 | Every fault listed as not recoverable ends with a nonzero exit, a named cause and the relay off |
| C7 | `rollback` and `disconnect` restore the state before: environment files byte for byte, firewall rules, relay state |
| C8 | Duplicated messages: 0. Messages republished by LabLink in `dds` and `direct`: 0 |
| C9 | Commands published while a transport was changed: none arrives twice, none more than 1 s late through LabLink |
| C10 | `ros status --json` and the app show the same requested and effective transport in every state |
| C11 | A host-key mismatch stops every mode before anything runs |
| C12 | The complete existing ROS Connect regression suite passes on the same binaries |
| C13 | An older LabLink (73af172, 734e202) reads the profiles written by this version, and the other way round |

## Performance (same machines, same data, runs interleaved, at least 5 each)

Latency is measured per message with sequence numbers and time stamps of the
benchmark's own. On one computer both ends share a clock. Between computers
the offset is estimated and its uncertainty is reported beside every one-way
figure; round-trip figures need no clock agreement.

| Id | Requirement |
|---|---|
| P1 | Managed DDS against unmodified DDS of the same middleware: median latency within 10 % or 50 us, P95 within 15 % or 100 us, P99 within 25 % or 250 us, whichever is larger |
| P2 | Managed DDS against unmodified DDS: throughput at least 95 %, lost messages at most 0.1 percentage points more |
| P3 | No LabLink process holds a DDS socket or a subscription while a `dds` connection is idle between checks |
| P4 | LabLink's background cost of a `dds` connection: below 1 % of one core on this computer, averaged over an interval that contains a check, and no process on the robot between checks |
| P5 | Discovery time and message latency are reported separately, never added or mixed |
| P6 | `relay` has no threshold against DDS: its cost is reported as measured |

## Selection (`auto`, only after the modes above pass)

| Id | Requirement |
|---|---|
| A1 | Native if it is healthy, else managed DDS, else the relay if it is permitted |
| A2 | No change of transport without `ros connect`, except within DDS by the daemon's repair; the relay is never entered without permission |
| A3 | Before a DDS connection replaces a relay, the relay's processes have ended |

Changed 2026-12-25, after an independent review and before the runs it applies
to: C7 no longer includes the relay when `dds` or `direct` is in force. A
rollback then refuses to start one (`never_relay.py`).
