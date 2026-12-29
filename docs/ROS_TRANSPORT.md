# ROS transports: native DDS, direct, relay

[ROS Connect](ROS.md) can bring ROS 2 messages to and from a robot in more
than one way. You choose which, and LabLink keeps to it.

```bash
lablink ros doctor jetson                  # does native DDS work, and if not, why
lablink ros connect jetson --mode dds      # native DDS only
lablink ros connect jetson --mode relay --allow relay
lablink ros benchmark jetson               # measure what is in use
```

In the app: the **Transport** list beside the Connect button.

| Mode | What it does | Forwarded by LabLink |
|---|---|---|
| `dds` | Tests your own ROS environment. If it reaches the robot, that is the connection, and nothing is configured. If it does not, or only in part (other middleware or distribution, hidden nodes, large messages lost), LabLink configures DDS in an environment of its own, tests that, and uses it if it is better | nothing |
| `direct` | Always uses an environment LabLink configures (what `ros connect` did before modes existed) | nothing |
| `relay` | Carries topics through the SSH session. Needs the `relay` permission | every message |
| `auto` | The first that works of: your own environment, a configured one, the relay if you permitted it | only as a relay |

**`dds` and `direct` use the same path.** In both, messages go from node to
node over DDS and no LabLink program touches them. They differ in who
configures DDS, not in speed.

## A choice is kept

- `dds` and `direct` never start a relay, also when it is permitted and would
  work. They fail, say why, and name the command that would use the relay.
- `relay` never falls back to DDS.
- A connection that was made another way is not used any more from the moment
  you ask for a different transport: its relay ends, `ros exec` refuses it.
- `auto` chooses when **you** connect. In the background LabLink repairs DDS
  with DDS and a relay with a relay; it never changes from one to the other.
- Topics named with `--send` limit commands, and DDS cannot keep a limit: while
  any are named only a relay is used, whatever the mode
  ([ROS.md](ROS.md#a-limit-on-commands)).
- Without a mode, connections behave as in earlier versions, except that the
  daemon does not replace a relay with DDS by itself. `--via relay` is
  the earlier, less strict form: it prefers the relay and may still connect
  directly.

Where to set it, nearest first:

```bash
lablink ros connect jetson --mode dds        # this connection, stored
lablink ros mode direct --device jetson      # this device, also after a disconnect
lablink ros mode dds                         # all connections
lablink ros mode                             # what applies, and what is in use
lablink ros mode unset [--device jetson]
```

The nearest one wins, also against a stricter one further away: a connection
made with `--mode relay` or `--via relay` keeps its relay when you set `dds`
for all. `lablink ros mode` lists every connection with what it uses.

`ros status` and the app show what was asked for and what is in use. They can
differ: "in use: nothing" is what a `dds` connection says when DDS fails.

## Is DDS working?

`ros doctor` looks at both ends and changes nothing, stores nothing. It tests
your own environment whatever the connection uses, and the one LabLink
configured if there is one. Each finding names the side it is on, what was
seen, what corrects it, and whether that takes your permission or a restart.

Finding each other and delivering messages are tested and reported apart,
in each direction. SSH, a ping or a topic list are never taken for either.

| Finding | Meaning | What corrects it |
|---|---|---|
| `local-ros-failure` | A publisher and a subscriber on one machine do not reach each other there | That machine's DDS configuration; the network is not at fault |
| `multicast-blocked` | Default discovery finds nothing (Wi-Fi, Tailscale, another subnet) | `--mode dds` configures unicast discovery |
| `multicast-only-to-here`, `multicast-only-to-robot` | Announcements pass in one direction | As above |
| `asymmetric-path` with `firewall-here` or `firewall-robot` | Unicast passes in one direction | A firewall rule; on this computer with `--allow firewall` |
| `client-isolation` | Nothing passes although both are on one Wi-Fi | The access point, a cable, Tailscale, or the relay |
| `not-discovered`, `discovered-one-way` | DDS programs do not find each other, or only one does | See the other findings beside it |
| `discovered-but-no-data` | They find each other and no message arrives | A firewall that knows only the discovery ports, or a path that drops data; no DDS setting |
| `interface-wrong`, `interface-missing` | DDS is bound to another network | Here: automatic. On the robot: `--allow robot-env`, then restart its nodes |
| `unreachable-locators` | A program announces addresses the other side cannot reach | Its interface selection, and a restart |
| `stale-locators` | A program announces an address its machine no longer has | A restart of that program |
| `competing-interfaces` | Several networks are up and Cyclone DDS was not told which to use | Name the interface |
| `receive-buffer` | Linux grants Cyclone DDS a smaller receive buffer than it asks for. Large messages can be late or lost; with a configured minimum the programs do not start at all | [One kernel setting](#large-messages-and-cyclone-dds), by that machine's administrator. LabLink names the command and never runs it |
| `receive-buffer-unknown` | That setting could not be read | Look with `sysctl net.core.rmem_max` |
| `address-changed` | The network is another one than when the connection was made | `ros connect` |
| `domain-mismatch`, `rmw-mismatch`, `distro-mismatch` | Different domain, middleware or distribution | Automatic; another distribution needs its container image |
| `discovery-server` | The two use different Fast DDS discovery servers | `joinable-discovery-server`: `--mode dds` joins the robot's (Fast DDS on Humble, Iron and Jazzy, servers given as addresses). Otherwise `ROS_DISCOVERY_SERVER`, by hand |
| `qos-incompatible`, `type-definition-mismatch`, `missing-message-type` | Discovery works, this topic does not | The nodes' QoS; the message package |

## Proposed, in place, shown to work

- `lablink ros connect jetson --preview` prints every file LabLink would
  write, what it would need permission for, and which of your running programs
  would keep their old settings. Nothing is written or tested.
- A configuration is *in place* when its files exist. It is *shown to work*
  only after messages arrived in both directions, and only for 15 minutes.
- DDS reads its configuration when a program starts. Programs that already run
  are listed, never restarted.
- `lablink ros rollback jetson` returns to the transport and environment
  before the last change, and prints which that is. After a switch that failed
  it is the connection you still had. While `dds` or `direct` is in force,
  wherever it was set, a rollback never leads to a relay: it is refused, and
  `connect --mode relay` asks for one by name. If it leads to a connection that
  may use a relay, the permission for that is withdrawn. A rollback also
  removes a firewall rule that came with the last change. A rule
  that has gone meanwhile is named, not added again. `lablink ros disconnect jetson` undoes everything.

LabLink's configuration is a file of its own, used by `ros shell`, `ros exec`
and whatever you start with `source`. Your shell files, DDS profiles, RMW and
firewall are not changed; the exceptions need a permission each and are listed
in [ROS.md](ROS.md#what-needs-your-permission).

## DDS compatibility

| | Cyclone DDS | Fast DDS |
|---|---|---|
| Multicast discovery | yes | yes |
| Unicast discovery | static peers; on Humble also the ports read from the robot's nodes | initial peers |
| Discovery server | does not exist | joins the robot's as a super client; it does not start one |
| Your own configuration | used as it is (`CYCLONEDDS_URI`) | used as it is (profiles file, `ROS_DISCOVERY_SERVER`) |
| Several networks | bound to the one on the path to the robot | peers on the path to the robot |

Humble and Jazzy in any combination of the two is described in
[ROS.md](ROS.md#mixed-distributions-and-dds-vendors): messages mostly pass,
nodes of Humble and later releases do not see each other, so LabLink asks for
`--allow cross-distro` and calls the result limited.

## Changing the transport while things run

LabLink does not move a running connection from one transport to another. A
change happens when you connect, in this order: the old relay is told to end,
LabLink waits until its processes on this computer have ended, and only then is
anything else tried. If they do not end, nothing else is started. (Whoever runs
a relay holds a lock for as long as its processes live. The robot's end stops
when its session closes, or after 10 seconds without a word.)

What LabLink can and cannot promise about commands:

- Its relay does not deliver a message twice, does not send again what was
  under way when it ended, and drops what is more than a second old.
- It cannot see or stop **your** programs. A program started over DDS keeps
  publishing over DDS after you change to the relay. If another one publishes
  the same command topic through the relay, the robot gets both. Stop the old
  one first.
- DDS itself may deliver old commands late after an interruption; see
  [ROS.md](ROS.md#when-the-path-is-lost-while-a-robot-moves). LabLink is not a
  dead man's switch.

This is why there is no automatic failover while commands flow.

## Design

- One place decides whether something stored may be used
  (`Profile::contradicts` in `crates/lablink-ros/src/transport.rs`), and the
  daemon asks it before it runs a relay. A relay for a `dds` connection is
  therefore not avoided in many places but impossible in one.
- The mode is stored in the connection's profile, settings for a device or for
  all in `ros/transport.json` in the state directory, not in `config.yaml`: an
  older LabLink refuses a configuration with a key it does not know, and going
  back to one must stay possible. For the same reason no value was added to an
  existing field of the profile; finer findings are a field of their own.
- A damaged `transport.json` stops ROS connections with an error. Taking it for
  "nothing chosen" could start a relay somebody had excluded.
- Announced addresses are read from the multicast announcements themselves
  during the test, passively. Participants without multicast do not appear.

## Limits

- A Fast DDS discovery server is joined, never started: that would need the
  robot's nodes to be restarted with another configuration.
- `unreachable-locators` and `stale-locators` need multicast announcements;
  without them the cause is only `not-discovered`.
- One-way latency between two computers is known only to half the fastest round
  trip. `ros benchmark` prints that uncertainty.
- Your own environment is tested only as a whole. If it contains a setting
  LabLink cannot pass on (a DDS file whose path has spaces, ROS security), it is
  reported as not tested instead of tested without it.
- The CPU figures of a benchmark include its own Python programs, listed apart
  from LabLink's.

## Measured

Commit b7ac191, packaged binaries, 2026-12-25; the final build 22db52e carries
messages with the same files. Reproduce with the commands in
[TESTING.md](TESTING.md#transport-modes). The thresholds were registered
before the first run (`tests/ros-transport/THRESHOLDS.md`).

**Simulation** (two containers on one computer and one clock; ROS 2 Humble;
1 kB messages at 100 Hz to the robot and back; 5 runs of 10 s each, order
shuffled; medians over the runs; "with a stream": 500 kB at 15 Hz, 60 Mbit/s,
from the robot meanwhile):

| Round trip, ms | Cyclone DDS P50 / P95 / P99 | with a stream | Fast DDS P50 / P95 / P99 | with a stream |
|---|---|---|---|---|
| Plain DDS, no LabLink running | 0.20 / 0.53 / 0.56 | 0.20 / 0.53 / 0.82 | 0.21 / 0.58 / 0.64 | 0.19 / 0.58 / 1.18 |
| `dds`, configured by LabLink | 0.20 / 0.52 / 0.54 | 0.20 / 0.52 / 0.95 | 0.21 / 0.57 / 0.58 | 0.19 / 0.57 / 1.23 |
| `direct` | 0.21 / 0.53 / 0.55 | 0.21 / 0.53 / 0.92 | 0.20 / 0.58 / 0.61 | 0.18 / 0.57 / 0.66 |
| `relay` | 0.72 / 0.96 / 1.10 | 0.73 / 1.08 / 2.18 | 0.78 / 1.04 / 1.71 | 0.70 / 1.02 / 1.44 |

- No small message was lost or doubled in any mode. `dds` and `direct` are
  within all thresholds of plain DDS: configuring DDS costs nothing per message.
- A series on the build before is kept but not used: other programs loaded the
  computer, plain DDS was five times slower as well, and `direct` missed its
  limits in one cell. The benchmark now repeats runs that others disturb; in the
  series above none was.
- **Very large messages by relay with Cyclone DDS:** 12 % (1 to 13 % in other
  series) of the 500 kB messages did not arrive, the others took about 70 ms.
  With 130 kB, a GO2 LiDAR cloud, none was lost (1.3 ms). Fast DDS lost none.
  Cause and remedy: next section.
- An idle `dds` connection costs under 0.5 % of one core here, with its check
  every 10 minutes, and runs nothing on the robot between checks.
- After 10 s without a path, messages flowed again within 0.1 to 0.4 s over
  DDS, however configured, and 1.8 to 3.9 s by relay (both middlewares, 3 runs
  each).

**Real machines** (a Humble workstation and a Jazzy workstation on different
networks, no route between them; LabLink's managed Jazzy container here; a test
program carried the DDS datagrams over a tailnet one for one, the relay used
its ordinary SSH session; 3 runs each):

| | Round trip P50 / P95 / P99 ms | with a stream (60 kB at 15 Hz) | Lost, both loads |
|---|---|---|---|
| `dds` | 39.1 / 41.2 / 45.6 | 39.1 / 41.2 / 46.0 | 0 of 6000 |
| `direct` | 39.0 / 41.1 / 45.3 | 39.0 / 40.6 / 42.5 | 0 of 6000 |
| `relay` | 39.2 / 41.3 / 44.6 | 39.3 / 42.2 / 63.2 | 0 of 6000 |

- The network is the whole latency. One way is about 20 ms, known only to +-19 ms.
- In an earlier run the relay lost 35 of 6000 in one stall of over a second: it
  drops what is older than a second.
- Changing relay, `dds`, relay while commands were sent: 1783 commands, none
  twice, the oldest 0.02 s old. No relay process was left on either machine
  when `dds` was in use.
- With DDS blocked, `dds` and `direct` failed with the reason and started no
  relay; the relay then connected when asked for.
- Path still for 3 s, twice: 203 state messages missing, 203 reported; every
  command discarded for its age reported (40 and 40). Commands sent before DDS
  has connected a new publisher (up to about a second) are seen by nobody.
- Cyclone DDS finds the other machine after 8 s when it starts first without
  multicast (its announcement interval); programs you start see that delay.

| Claim | Evidence so far |
|---|---|
| Modes, faults, corrections, rollback, older versions | **Simulation**, `tests/ros-transport/run.py` |
| Performance | **Simulation**, and **real** workstations as above |
| The robot's side on ARM64 (SSH, inspection, the relay's program) | **Emulation**, `tests/ros-campaign/arm64.py`; no DDS between machines, nothing about speed |
| Physical robot, Jetson, real Wi-Fi or a shared LAN between two machines | **Not tested**; [January checklist](ROS_JANUARY_CHECKLIST.md) |

## Large messages and Cyclone DDS

Cyclone DDS asks Linux for a receive buffer of 1 MiB. Linux grants
`net.core.rmem_max`, by default 208 kB, which is less than one message of
500 kB. When the packets of a message come faster than they are read, the
buffer overflows; Cyclone asks again (about 70 ms), and loses the message if
newer ones replace it meanwhile. This happens without LabLink, too: in single
runs plain Cyclone DDS lost up to 4 % at 500 kB and up to 77 % at 1 MB.

**How the relay counts them.** Cyclone DDS does not say what it lost of a
best-effort publisher. The compiled relay reads the sequence numbers from the
headers of the packets it receives anyway, which costs next to nothing. The
Python relay (`--rate`, `--jpeg`, or where the compiled one cannot run) has
Cyclone trace every packet instead, and that slows the thread that empties the
buffer: with the same trace, a plain subscriber lost 5 % of its 500 kB messages
where it lost none without it. These losses happen on the robot, before the
relay has the message; both programs report them. A **reliable** publisher
repeats what was lost: raw 640x480 images at 30 Hz arrived 300 of 300.

**The last step**, from the relay to your own programs, is shared memory with
Fast DDS and loses no large messages (over UDP it lost up to 98 % of a
best-effort camera). It needs about 80 MB free in `/dev/shm`; with less,
`ros status` warns. A program that reads too slowly still loses messages of
its own, which LabLink does not see.

## Going back to an earlier version of LabLink

Versions before the transport modes do not know them: they read a `dds`
connection as an ordinary one, which may use a relay if you permitted that.
Before you install one, withdraw the permission or disconnect.
