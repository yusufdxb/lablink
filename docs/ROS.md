# ROS Connect

Two machines can SSH to each other and still not see one ROS 2 topic. ROS
Connect finds out why, builds an environment on this computer in which the
robot's topics arrive, and proves it with messages in both directions.

```bash
lablink ros connect jetson-a                      # diagnose, repair, verify
lablink ros shell jetson-a                        # a shell in the verified environment
lablink ros exec jetson-a -- ros2 topic list      # one command in it
```

In the app: open **ROS Connect**, choose the robot and click **Connect**.

It is optional. LabLink has no ROS dependency, and until you connect a robot
nothing ROS-related runs. This computer does not need ROS either: a
container of the robot's distribution can stand in.

Which way messages may take, native DDS only for example, is your choice:
[ROS_TRANSPORT.md](ROS_TRANSPORT.md).

## What "connected" means

| State | Exit | Meaning |
|---|---|---|
| CONNECTED | 0 | LabLink's own test messages (small and 60 kB) arrived in both directions, the robot's running nodes are visible from here, and nothing in use is known to be incompatible |
| LIMITED | 10 | Messages pass both ways, but something is missing; each limit is listed |
| ACTION REQUIRED | 7 | LabLink knows the next step and may not or cannot take it |
| FAILED | 11 | Every environment it could try was tested and failed |
| UNREACHABLE | 5 | No SSH session; ROS was not evaluated |
| IDENTITY MISMATCH | 6 | The robot's host key is not the pinned one; nothing was run |
| NOT VERIFIED | 12 | `check` found that your own environment does not reach the robot, or a stored result is older than 15 minutes (`status`) |

SSH, ping, an installed ROS or a node list never make a connection
"connected". There is one path to that state: messages that arrived.

## How it works

1. **Observe.** One fixed script per machine reads `/opt/ros`, shell startup
   files, the environment and UDP sockets of running nodes, DDS XML files,
   interfaces and routes. It starts no ROS process. A plain UDP test then
   shows whether unicast, multicast and large datagrams pass in each
   direction, in the ROS domain's port range.
2. **Diagnose.** Twelve checks turn the facts into causes. The same facts
   always give the same causes.
3. **Plan.** An ordered list of environments for *this computer*: domain,
   middleware, interface and discovery method follow the robot.
4. **Try and verify.** Each candidate is rendered into its own directory and
   tested with messages. The first that works is kept; the others are
   deleted. The previously verified environment stays until a new one is
   verified.
5. **Remember.** The next connect starts with what worked last, adapted to
   the current addresses.

### What it repairs by itself

| Cause | Repair |
|---|---|
| Different ROS domain, middleware or a stale environment here | A managed environment that follows the robot's running nodes |
| DDS bound to a wrong or missing interface here | Bound to the interface on the path to the robot |
| Multicast blocked (Wi-Fi, Tailscale, another subnet) | Unicast discovery to the robot; nothing changes on the robot |
| Same, and the robot runs Cyclone DDS on Humble | Those nodes listen on random ports. LabLink reads the ports from the running nodes over SSH and addresses them directly |
| Another ROS distribution here | An isolated container of the robot's distribution, if its image is present; else a relay, if you permit it |
| No ROS here | An isolated container of the robot's distribution, if its image is present |
| The robot's address changed | Followed through its host key; the environment is rebuilt |

### What needs your permission

Pass `--allow WHAT` for one run, add `--for 8h` to let it last that long, or
`--remember` to keep it. When a permission ends, so does what it allowed: a
relay stops within seconds; a firewall rule is removed when you withdraw the
permission, or by the next `ros connect` or `ros check` after it ended (the
daemon has no `sudo`).

| Permission | What happens |
|---|---|
| `download` | Pulls the official `ros:<distro>-ros-base` image and builds `lablink-ros-env:<distro>` on it. No package is installed on this computer |
| `firewall` | One ufw or firewalld rule on this computer: UDP, from the address LabLink authenticated the robot at, to the DDS ports of the domain its nodes report. Rolled back if messages do not pass. A firewalld rule lasts until firewalld restarts; connect again to restore it. Needs passwordless `sudo` for that tool |
| `robot-env` | Writes `~/.local/state/lablink/ros-env/connection-<id>.sh` on the robot. Nothing uses it until you start nodes with it |
| `relay` | Bridges topics, and the services and actions you name, through the SSH session when ROS itself cannot get through. Lasts 8 hours unless you say otherwise ([below](#when-only-ssh-gets-through)) |
| `cross-distro` | Connects your ROS directly to a different distribution (see below) |

### What it only tells you

SROS 2 keys, discovery servers,
QoS written into nodes, missing or different message packages, and packages
to install with apt. LabLink does not install system packages even with
permission, because it could not promise to undo it.

### What it never does

- Restart, stop or reconfigure a node, on either machine.
- Publish, call or set anything on a robot's topics, services or parameters,
  except topics you name with `--send`. The test uses two topics of its own, `/lablink_probe_<random>_*`; topics
  given with `--topic` are only listened to.
- Report success for a state it did not observe.

The message test does join the robot's ROS domain for a few seconds, as a
hidden node on each end (rclpy announces every new node once on
`/parameter_events`). DDS discovery is a little traffic; do not run it at
a moment when the robot's network must be quiet.

## Mixed distributions and DDS vendors

Measured with recorded GO2 sensor data and the Unitree message packages, all
36 combinations of Humble, Jazzy and Lyrical with Cyclone DDS and Fast DDS
(`tests/ros-campaign/matrix.py`, containers):

- **Humble with Jazzy or Lyrical:** most messages pass, so "a topic arrives"
  looks like success. But nodes are invisible to each other, and a Jazzy or
  Lyrical node in the domain made `ros2 node list` *fail on a Humble robot
  that runs Cyclone DDS* in 7 of 8 measurements. The same vendor on both sides does not help.
- **Jazzy with Lyrical:** messages pass and nodes see each other, except the
  next case.
- **Lyrical on Fast DDS crashes a Humble or Jazzy robot's Cyclone DDS
  programs.** Once a Lyrical program subscribes to the robot's topics and a
  second Lyrical program starts, the publisher on the robot dies with a
  segmentation fault (6 of 6 runs; `tests/ros-campaign/crash.py`). No
  other combination did. LabLink never uses it, whatever you allow, but it
  cannot stop a terminal on some laptop: keep such computers out of the
  robot's domain, or install `ros-lyrical-rmw-cyclonedds-cpp` on them.
- **A Lyrical robot on Fast DDS** delivers nothing to Humble or Jazzy clients
  on Cyclone DDS.
- **A GO2 (Cyclone DDS) and a client on Fast DDS**, any distribution:
  `/sportmodestate` never arrives. The robot's firmware sends more fields
  than the published message definition has; Cyclone DDS ignores them, Fast
  DDS drops the message. Use Cyclone DDS, as LabLink's environments do.

So LabLink never lets a node of another distribution join the robot's domain
unless you pass `--allow cross-distro`, and such a connection is always
LIMITED. The permission covers that one run: later checks and the daemon
report NOT VERIFIED instead of joining, unless you store it with
`--remember` or `lablink ros policy`. The default
is an isolated environment of the robot's distribution:

- a container on the host network, running as you, without capabilities,
  with LabLink's environment directory mounted read-only;
- started by `lablink ros shell` and `ros exec`, removed when they end;
- your own ROS installation and shell files are not touched.

It shares the host's network and IPC namespaces (DDS needs both), so it
isolates the ROS installation, not the network.

Extra message packages: build them for the robot's distribution and pass
`--overlay /path/to/install/setup.bash`.

## When only SSH gets through

NAT, client isolation, a firewall that must stay closed, a gateway device or
a tailnet in userspace mode leave no path for DDS, whatever the settings.
With `--allow relay`, LabLink joins the two machines through the pinned SSH
session instead: one hidden node on the robot in its nodes' own environment,
one here in an environment of its own limited to this
computer, and serialized messages between them. Nothing is installed, no
port is opened and no firewall is changed. It also reaches robot nodes that
are limited to their own machine, without restarting them.

- **Topics by themselves, services and actions by name.** Node names do not
  cross, so such a connection is always LIMITED. `--call NAME` lets programs
  here call a service, an action, or a node's parameters
  ([below](#services-actions-and-parameters-by-relay)).
- **The two ends may run different distributions.** Each speaks DDS only on its
  own machine, so they never meet in one domain, and nothing has to be
  downloaded: a Humble laptop and a Jazzy robot need no container. Both ends
  compare how every message type is laid out, field by field. A type that
  differs is named and its topics are not carried. Of the 163 types that
  Humble's base installation has, six differ in Jazzy; `sensor_msgs/Range` is the only one
  that robots commonly publish.
- **The robot's topics are offered here**; one is subscribed on the robot
  only while something listens to it here.
- **Message types must be loadable at both ends.** On the robot, the relay
  uses the workspaces of the running nodes. A type that one end cannot load
  is named in the result; its topics are not carried.
- **Nothing goes to the robot** except topics you name with `--send TOPIC`.
  The robot acts on what you send: do not name motion topics lightly. The
  list is stored; `--send none` clears it. While it names a topic, only a relay
  is used ([why](#a-limit-on-commands)). A topic that another relay
  publishes here is held back, so that one robot cannot steer another.
- **Only your own programs get in, and only through LabLink's environment.**
  The relay's end on this computer is a ROS domain of its own, on Fast DDS
  through shared memory and the loopback address. Every connection has ROS
  security keys (SROS 2) that only your account can read, and a program without
  them neither sees nor sends anything there: not another computer, not
  another account on this one, not another connection's programs. Start your
  tools with `ros exec`, `ros shell` or the environment file. The keys go with
  `ros disconnect`. Without them no relay starts. See
  [who can command a robot](#who-can-command-a-robot).
- **The relay is a compiled program that travels with the connection.** LabLink
  brings it for Humble, Jazzy and Lyrical on x86-64 and ARM64, checks it on the
  robot against the checksum it was released with, and deletes the file in the
  moment the program starts. Where it cannot run, and with `--rate` or
  `--jpeg`, a Python program does the same. `ros status` names both ends'
  programs and why.
- **Each relayed robot has a ROS domain of its own here**, never the robot's
  number, so that topics of two robots, or of a simulator you run, never
  meet on this computer. `ros shell` and `ros exec` select it; a plain
  terminal does not see the topics.
- **A link slower than the data costs messages, not time.** What waits longer
  than half a second is dropped and counted (`ros status`), bulk best-effort
  sensor streams keep only the latest queued frame under congestion, small
  state and command frames preempt bulk transfers via 32 kB chunked
  interleaving, compressible large payloads use adaptive `zlib` framing when
  both ends support it, and a message that arrives more than a second late is
  not published, commands included. Latched topics of the robot are exempt.
  Topics to the robot never are, and a latched message from before the relay
  started is not sent to it.
- **A busy robot costs messages too, and they are counted.** While the relay
  gets no CPU, DDS keeps up to 250 messages of a topic for it (30 of images
  and point clouds, about half a second of a 500 Hz topic). What is lost
  beyond that is counted by the sequence numbers the publishers themselves
  give their messages, see [Is every message accounted for?](#is-every-message-accounted-for).
  An order that waited more than a second in a stalled relay here is dropped
  and reported.
- The daemon runs the relay and starts it again after an interruption. Each
  end stops by itself 10 seconds after it last heard from the other.

It is slower than a direct connection: every message pays the SSH round
trip. LabLink offers it only when no direct way exists.

### Services, actions and parameters by relay

```bash
lablink ros connect robot --mode relay --allow relay \
    --call /navigate_to_pose --call /arm --call /controller_server
lablink ros exec robot -- ros2 action send_goal --feedback /navigate_to_pose ...
lablink ros connect robot --call none        # withdraw
```

- `NAME` is a service, an action (its goal, cancel, result, feedback and status
  together), or a node, which means its parameters, reading **and** setting.
- Nothing else can be called, and both ends check it. As with `--send`, DDS is
  not used while something is named, because DDS could not keep the limit.
- A call is delivered once or not at all. One that is older than a second when
  it reaches the robot is refused, one that was under way when the session broke
  is never sent again, and `ros status` counts both. ROS has no way to tell the
  caller: it waits, as for any service that does not answer.
- It needs the compiled relay at both ends (Humble, Jazzy, Lyrical on x86-64 and
  ARM64). At most 60 services, 32 MB for one request or answer.
- The first `ros2 param` or `ros2 node` command may say "Node not found" while
  `ros2` starts its helper; the next one works, as without LabLink.
- What may be sent belongs to one ROS system on one computer:
  [where commands go](#where-commands-go).
- `ros2 action send_goal` of Jazzy ends on Ctrl-C with "Executor is already
  spinning" as it sends its cancel request, also without LabLink. By relay the
  request did not leave in 2 of 30 tests. Do not use Ctrl-C there as a stop: use a
  program that waits for the answer, which always got it (15 of 15).

## Which ROS on that computer

LabLink connects to **a computer with ROS 2 data**, not to a kind of robot: a
desktop that runs nodes, a workstation a robot is plugged into, a single-board
or industrial computer, a simulator, a bag that is played. What it looks at:

| On that computer | What LabLink does |
|---|---|
| ROS in `/opt/ros` | Uses it |
| Built from source, or a conda, pixi or RoboStack environment | Found through its running nodes, the shell files, `~/ros2_*/install` and the usual conda folders |
| In a Docker or Podman container | Used if the login may use the engine; the test and the relay then run inside. With `--network host` DDS works too, with a network of its own only the relay does. If the login may not use the engine, the result says so |
| Nodes of another account, such as a system service | Their domain is read from the UDP ports that are open. Their other settings cannot be read |
| No nodes at all, but another computer's data arrive there | Direct DDS is tried; if those nodes do not reach this computer, the relay passes on what arrives there |
| Several domains or containers | The one most nodes use, and the result names the others. The connection then stays with it. `--domain N`, `--container NAME` choose, `--container none` the computer's own ROS; `auto` lets LabLink look again. With `--send` or `--call` LabLink does not guess: [where commands go](#where-commands-go) |

A result also says whether **the source's own data** arrives. Test messages show
that the way is open; `live data arrives (/scan)` shows that there is something
on it. "Only test messages so far" means that nothing was published in those
seconds. If a topic speaks there and does not arrive here, it is not called
connected. "It is not proven that the robot itself publishes them": messages come in
here, and the source's own publishers could not be told from others in the same
domain, for example a bag that is played on this computer. Only Fast DDS writes
the machine into a publisher's id, so over Cyclone DDS this is always the
answer. By relay it means the data in the source's ROS domain, wherever in it
they are published. In the app this is the row *ROS data*. It describes the
moment of the test and is no login: without ROS security a publisher can
pretend to be another.

## Several robots

ROS separates machines by domain only. Two robots that ROS reaches directly
in one domain get each other's topics and everything you publish, whatever
LabLink does; such a connection is LIMITED and says so. Give each robot its
own `ROS_DOMAIN_ID`. Relayed robots are kept apart on this computer (above),
but not where they are: robots with one domain on one network hear each
other, so what a relay sends to one can reach the others. LabLink cannot see
that network and says so whenever two connected robots use the same domain.

One machine can run several ROS systems as well. LabLink follows the one most
of its nodes belong to, which on a shared workstation may be somebody else's;
`ros check` then lists `nodes-disagree`. Look at the domain in the result
before you use the connection. With `--send` LabLink asks which one you mean.

## Who can command a robot

| Way | Who can publish to the robot |
|---|---|
| `dds`, `direct`, or ROS without LabLink | **Everybody who can send UDP to the robot, or to a computer in its domain.** DDS has no login. A domain number is not a password, and neither is a hidden topic name. LabLink configures DDS and does not change this. If others share the network, use ROS security (SROS 2) on the robot, a network of its own, or the relay |
| `relay` | Whoever may log in to the robot by SSH, and on this computer your account's programs that have the connection's keys; only on topics named with `--send`, and until the permission ends |

### Where commands go

What you name with `--send` or `--call` is for one ROS system: a computer, by its
pinned host key, a ROS domain on it, and a container on it or the computer
itself. `ros status` prints it. LabLink sends nothing until all of that is
certain, and never decides it for you:

- **It is uncertain, so LabLink asks** (ACTION REQUIRED, exit 7, nothing is sent):
  ROS runs there in several domains, in several containers, or in one and on the
  computer itself; containers run there that LabLink may not or cannot look into;
  a ROS process of another account runs there and its domain cannot be seen; the
  domain or container you named is not there while others are. Answer with
  `--domain N` and `--container NAME`, or `--container none` for the computer
  itself. A connection that you already have is no answer, because LabLink
  chose it; after `ros rollback` it counts as yours.
- **Another system is chosen later:** what was permitted stays with the first
  one. Name it again together with the new choice. If you had both, name both
  `--send` and `--call`, `none` for what you give up; else nothing is changed.
- **The computer has another host key than before,** also after you trusted the
  new one: name it again.
- **Connections made with `--send` by 0.4.6 or older** have no note of whom it was
  for. They wait until you connect once; the background service does not start
  their relay.
- While LabLink tests a relay, it carries no commands. They start when the
  test has shown which system is at the other end.

What this does not do:

- **All nodes in one domain that reach each other are one ROS system.** Two
  containers on the host network, or on one Docker network, with the same domain
  hear the same topics, and so do robots on one network. LabLink sees that
  containers are there, not that they share a network. Give them different
  domains.
- A computer is known by its SSH host keys. Copies of one disk image that have the
  same keys are one computer for LabLink: give each its own.
- A domain or container that you chose for a connection that only receives stays
  chosen under that name, also when another computer has it now. `--send` then
  goes there. After replacing a computer, `lablink ros disconnect` it first.
- A container is known by its name. A new container with the same name is the
  same one for LabLink.
- It does not know what your nodes do with a command.

### A limit on commands

LabLink checks what is sent to the robot in one place only: the relay. On
native DDS it checks nothing, and does not claim to.

- **By default a relay carries no command.** `--send TOPIC` names what may pass.
- **Naming a topic rules DDS out**, in every mode, because DDS would let every
  other topic through as well. `auto` then uses a relay you permitted, or
  connects nothing and says why. `--mode dds` and `--mode direct` are refused.
  To give the limit up: `--send none`, and `--call none` if you named calls.
- **To only watch a robot**, use `--mode relay` and name nothing. `auto` without
  named topics may connect directly, and then nothing is limited.
- **LabLink never goes from a relay to DDS by itself**, also not when the
  relay's permission ends. When you connect again and DDS takes its place, the
  result says that commands are no longer limited.
- `ros status` shows it as `commands to the robot`, `--json` as
  `transport.commands`: `named-topics` or `not-limited`.

The limit holds for programs in LabLink's environment for this robot. It is no
barrier for a program that reaches the robot without LabLink.

On a computer that several people use: ROS's own helper for the command line,
which `ros2 topic list` and the like start unless told `--no-daemon`, answers
every account on that computer. Without a key it tells the names and types of
the topics; it passes no message on and sends none. LabLink starts it after a
connect so that the first `ros2 topic list` is right, but for a relay only
where nobody else has an account.

The relay's end **on the robot** is an ordinary node in the robot's own ROS
domain. It protects the way to the robot, not the robot's own network: others
there can still publish to it, as they could before.

Development versions before this one protected the local end only with ROS's
"localhost" setting. From Jazzy on that chooses whom to look for, not who may
connect: another computer on the network could publish on a `--send` topic.
Connections made then have no keys, and their relay does not
start until you connect again.

## Weak links

LabLink connects ROS directly whenever that works and falls back to the
relay when it does not. Direct DDS has no brakes: on a link that is too
small, large topics stop and the rest gets old.

**One weak direct client slows everybody.** The GO2 publishes with reliable
QoS, so its publishers wait for the slowest reader. In simulation, one client
on a 5 Mbit/s link left three clients on good links with 18 % of the data,
15 seconds late; the robot's own nodes read from the same publishers. That
is DDS, and nothing on the client's side changes it. Through the relay, the
same weak client had no effect on the others. Connect a computer with a poor
link by relay, and tell the relay what matters:

```bash
lablink ros connect jetson-a --via relay --allow relay --for 8h \
    --rate /lowstate=50 --rate /utlidar/imu=100 --jpeg /camera/image_raw
lablink ros policy jetson-a --rate none --jpeg none      # back to everything
```

- **Topics:** a topic uses the link only while something here subscribes to
  it. There is nothing to configure.
- **`--rate TOPIC=HZ`** leaves messages out on the robot, before the link.
  Whole messages only, and never of a latched topic.
- **`--jpeg TOPIC`** also offers a camera as `TOPIC/compressed`, the name and
  type `image_transport` uses. The raw topic stays, unchanged. JPEG loses
  detail. 8-bit colour and grey images only; the robot needs
  `python3-opencv` or `python3-pil`, which LabLink does not install.
- **`--via relay`** uses the relay although ROS could connect directly.
  `--via auto`, the default, prefers the direct connection.
- **`ros status`** shows what the link carries. When messages are dropped,
  the connection says that the link is full, at what rate, and which topic
  takes most of it.
- **What you send to the robot is never thinned or changed**; a rate limit on
  such a topic is refused. A message that did not get there (more than a
  second late, too many, another type) is counted apart, shown as a warning
  and kept in `lablink history`.

Rates and JPEG do nothing on a direct connection, and `ros status` says so:
that would need a LabLink program among the robot's ROS nodes.

## When the path is lost while a robot moves

Measured in simulation (a TurtleBot3 in Gazebo with Nav2, motion read from
the physics engine; `tests/ros-campaign/sim.py`), path cut for 0.4 to 45 s:

- **LabLink is not an emergency stop and not a dead man's switch.** A base that holds the last velocity
  command keeps moving while the path is gone, for as long as it is gone.
  Nothing on the operator's side can stop it. Use a base or a node on the
  robot that stops by itself when commands end.
- **A goal belongs to the robot once it has it.** Nav2 went on and arrived.
  The operator's action client may never hear the result.
- **By relay, old orders are dropped.** Velocity commands and goals sent while
  the path was gone were not carried out afterwards; none arrived twice or
  out of order, none more than a second late.
- **By direct DDS, old orders can be carried out late.** That is reliable
  QoS: the last ten velocity commands arrived together when the path was
  back, up to half a second old at 20 Hz, and a goal ordered during a 3 s cut
  started 2.6 s late. After 20 s it was lost, and the client was told
  nothing but that no answer came.
- **What you are told.** Messages the relay dropped are counted. When the
  session itself ends (about 10 s without the other end), the messages that
  were on their way to the robot are reported as UNCONFIRMED: they may or may
  not have been carried out, and LabLink never sends them again.

## Is every message accounted for?

By relay, `ros status` says what became of the messages, over all sessions
since the daemon started the relay:

```
messages: 184210 delivered, 1235 lost
```

- **Delivered** means published on the other computer, which has confirmed
  it. From there on DDS brings it to your nodes as it would from any other
  node; a node that does not read in time loses messages without LabLink.
- **Lost** is counted, not estimated: what DDS lost before the relay could
  read it (for each publisher by the sequence numbers it put on its
  messages), what did not fit through the link, and what came too late.
  Counting starts with the first message read after somebody here subscribes.
  A gap is judged 2 to 6 seconds after it appears; until then it is shown as
  "not known yet", as are messages to the robot that it has not confirmed.
- **Of unknown fate** is what nobody can know, and is never shown as zero
  loss: messages to the robot that were under way when the session broke, and
  the last messages of a publisher that ended or fell silent while the relay
  got no CPU. A best-effort publisher never says what its last number was. If
  its last messages are lost on the robot's own network, with no sign of
  trouble on the robot's computer, nobody can notice, LabLink included.
- **Not counted while interrupted**: between two sessions nothing is read, on
  either side, so what was published then, commands included, is in no other
  count. The number of interruptions and their length are shown. The length
  includes the first 3 seconds of the new session, in which topics are
  subscribed again.
- **None lost** appears only when none of these is left open. The relay also
  numbers its own messages: one that came twice is not published twice, and
  a rate limit you asked for is `thinned`, not lost.

Where the numbers come from: Cyclone DDS hands them out neither to ROS nor
through an event, so the relay reads them from Cyclone DDS's own trace, which
it keeps in its memory and discards at once (0.04 of a CPU core and 4 MB at
1200 messages per second). Fast DDS counts by itself; from ROS 2 Jazzy on the
relay checks that count against the numbers. It does not tell late, reordered
or doubled messages apart (`delayed`, `reordered`, `duplicates` stay near 0).
In Humble it cannot, and reports "of unknown fate" when the publishers' stamps
show a hole that Fast DDS did not count. Fast DDS may also give up on a
publisher without a word, while a reader stands still for a second or more
(the relay then ends and starts anew, as an interruption) or, rarely, under
extreme load. So with Fast DDS the relay never says "none lost": `uncounted`
says that some may be missing from the count. With another DDS losses before
the relay are not counted at all, and `uncounted` says so, too. A direct
connection has no LabLink program in it that could count anything.

## How many clients, how much data

Measured in **simulation** (containers on one 24-thread computer, recorded GO2
data with its real types, rates and QoS, each client a LabLink of its own,
Humble, Jazzy, Lyrical and no-ROS clients mixed). "Served" means every client
got at least 95 % of what the recorded rate asks for on every topic in the
same 12 seconds, and the LiDAR with a 95th percentile below 100 ms.

| Data per client | Direct DDS, no link limit | Relay, no link limit | Direct, 200 Mbit/s link | Relay, 200 Mbit/s link |
|---|---|---|---|---|
| State (4 topics, 1200 messages/s, 9 Mbit/s) | 64 | 32 | 16 | 16 |
| State, LiDAR and scan (25 Mbit/s) | 64 | 32 | 4 | 4 |
| LiDAR and raw 640x360 camera at 15 Hz (100 Mbit/s) | 64 | 16 | 1 | 1 |
| Everything (110 Mbit/s) | 64 | 16 | 1 | 1 |

64 was the largest population tried; for the camera and for everything it was
measured with multicast blocked, which sends the data the same way. What gives
out first:

- **Direct DDS: the link.** The robot sends every client a copy (7 Gbit/s for
  64 clients with everything), at almost no CPU cost. On a link that is too
  small, large topics stop altogether and what still arrives is up to two
  seconds old.
- **The relay: the robot's CPU**, about 0.15 to 0.4 of a desktop core per
  client for state topics, because each message passes through Python. An
  Orin's cores are slower: expect clearly fewer clients there (not
  measured). On a link that is too small it drops large messages first and
  keeps state topics flowing.
- **Large messages by relay with Cyclone DDS** (more than about 250 kB): the
  robot's receive buffer is too small by default, and the relay's packet
  tracing makes that worse. `lablink ros doctor` says so; see
  [the setting](ROS_TRANSPORT.md#large-messages-and-cyclone-dds).
- LabLink's environments use multicast to find the robot, never for data.
  With Cyclone DDS's default (data by multicast as well) all clients lost
  data together somewhere between 16 and 32 of them.

A raw camera does not fit a shared Wi-Fi. What the options above change, on
a simulated link (2 ms, 0.1 % loss) and with everything subscribed: state,
LiDAR, scan and a 640x360 camera at 15 Hz. "Limited" means state topics at 50
to 100 Hz and the camera as JPEG, 22 instead of 107 Mbit/s per client.

| Link | Clients served, relay | Clients served, relay, limited | One client, LiDAR p95: direct / relay / limited |
|---|---|---|---|
| 50 Mbit/s | 0 | 2 | 4.7 s / 0.4 s / 31 ms |
| 100 Mbit/s | 0 | 4 | 2.4 s / 0.24 s / 17 ms |
| 200 Mbit/s | 1 | 8 | 34 / 36 / 10 ms |
| 1000 Mbit/s | 4 | 16 | 7 / 19 / 9 ms |

Direct DDS without limits served 1 client at 200 and 8 at 1000 Mbit/s.
The LiDAR cloud is then three quarters of the traffic. Beyond that, the
relay's own cost on the robot is the limit: 0.25 to 0.4 of a desktop core for
each client.

**With the compiled relay** (0.5.0; the figures above are of the Python one of
2026-12-24). `tests/ros-sources/clients.py`, simulation on one computer that
others used too: state topics, LiDAR scan, a 130 kB cloud at 10 Hz and a JPEG
camera at 15 Hz, about 20 Mbit/s for each client, each a LabLink of its own, Humble,
Fast DDS, 12 s each. "Missed" is counted by numbers in the messages.

| Clients | Relay: missed, cores on the source | Direct DDS: missed, cores on the source |
|---|---|---|
| 1 | 0 of 4816, 0.11 | 0 of 4814, 0.11 |
| 4 | 0 of 19223, 0.16 | 0 of 19254, 0.10 |
| 8 | 0 of 38481, 0.43 | 81 of 38505, 0.28 |
| 16 | 0 of 76813, 0.96 | 0 of 76507, 0.51 |

The cores include the simulated robot's own program. More than 16 clients, raw
images and weaker processors were not measured.

## Background monitoring

The daemon re-verifies connections that worked once: every 10 minutes
(every 2 when it depends on ports read from running nodes), and shortly
after this computer's networks, the robot's address or its availability
change. After a failure it repairs within LabLink's own files and your
stored permissions; it never uses `download` or `firewall`. It retries after
30, 60, 120, 240 and 480 seconds, then waits for a change or for you. When
a connected robot goes offline, the daemon marks the connection UNREACHABLE
(within about a minute); without the daemon, `status` shows the last result
until it is 15 minutes old.

A repaired environment applies to programs started after the repair.
Programs that already run keep the environment they were started with.

```bash
lablink ros policy jetson-a --monitor off
lablink ros policy jetson-a --auto-repair off --interval 1800
```

## Undo

A failed attempt is rolled back immediately. Changes outside LabLink's files
are recorded before they are made, so an interrupted repair is undone by the
next run. LabLink looks before it changes something, and neither records
nor undoes what was already there. `lablink ros disconnect <device>` undoes everything that is still
in effect and deletes the connection. If something cannot be undone (`sudo`
asks for a password again), it stays on record and disconnect says so. Container images are kept;
remove them with `docker rmi lablink-ros-env:<distro>`.

## Automation

Every command takes `--json` (`schema_version` 1). `ros connect` and `ros
check` return:

| Field | |
|---|---|
| `state`, `exit_code`, `summary` | As in the table above |
| `causes[]` | `code`, `side` (`here`, `robot`, `between`), `blocking`, `summary`, `evidence[]`, `hint` |
| `checks[]` | `id`, `title`, `verdict` (`pass`, `warn`, `fail`, `not-tested`), `summary` |
| `attempts[]` | `environment`, `fixes[]`, `result` (`verified`, `failed`, `robot-must-change`, `not-allowed`), `detail`, `rolled_back[]` |
| `relay` (`ros status`) | `up`, `rtt_ms`, `topics`, `active`, `messages_in/out`, `bytes_in/out`, `delivered`, `dropped` (`lost_before`, `lost_link`, `lost_late`), `unknown`, `uncounted[]`, `interruptions`, `uncounted_ms`, `delayed`, `reordered`, `duplicates`, `thinned`, `commands_read`, `commands_confirmed`, `commands_lost`, `commands_unknown`, `commands_pending`, `rate_bps`, `link_full`, `traffic_bps`, `dropped_by`, `restarts`, `error` |
| `needs[]` | `permission` (or null when only a person can do it), `what` |
| `environment`, `env_file` | The environment in use, and a file to `source` in bash (native environments) |

An agent should run `ros check --json`, then `ros connect --json`, and ask a
person before adding any `--allow`. `ros status --json` reads stored results
without touching the network; trust `state` only when `fresh` is true.

Causes in the report of a successful repair have `blocking: false`: they
explain what was wrong with your own environment.

## Requirements and platforms

| | |
|---|---|
| Robot | Linux on x86_64 or ARM64, ROS 2 under `/opt/ros`, `bash`, `python3`, a trusted host key and an SSH login without prompts. Nothing is installed |
| This computer | Linux with Python 3. For an isolated environment, Docker or Podman usable without `sudo` |
| macOS | Apple silicon, macOS 14 or newer. LabLink installs ROS 2 itself, with your permission: [MACOS_ROS.md](MACOS_ROS.md) |
| Distributions | Humble, Jazzy and Lyrical are tested as clients; Humble and Jazzy as robots through LabLink. Others are handled by the same rules, untested |
| Middleware | Fast DDS and Cyclone DDS. Others are named, not configured |
| ROS in a container or built from source on the robot | Supported, see [Which ROS on that computer](#which-ros-on-that-computer) |
| IPv6 | Not used |

## Evidence

| Claim | Evidence |
|---|---|
| Diagnosis, planning, permissions, rollback, crash recovery, retry limits | Unit tests with a simulated pair of machines (`cargo test -p lablink-ros`) |
| The failures in the tables above are diagnosed and repaired | **Simulation**: `tests/ros-harness/run.py`, real ROS 2, `lablinkd`, OpenSSH and firewalls in container pairs; delivery confirmed with `ros2 topic echo/pub` |
| Many clients, mixed distributions, weak links, roaming, several robots, missing or different message definitions | **Simulation** with recorded GO2 data: `tests/ros-campaign` (netem links, no radio, no robot) |
| A complete simulated robot (TurtleBot3, Gazebo, Nav2) used through LabLink: goals, cancel, velocity, TF, map, LiDAR, services, RViz2; path, LabLink and Nav2 lost while it drives | **Simulation**, 105 of 105 checks, 2026-12-24 (`tests/ros-campaign/sim.py`) |
| The robot's side on ARM64 | **Emulation** (qemu, `tests/ros-campaign/arm64.py`): SSH, fingerprint and the relay program. Emulated DDS cannot use multicast, so no DDS connection between machines was tested on ARM64, and nothing about speed |
| Isolated environment, image build, host left unchanged | **Simulation** of the robot, real computer: `tests/ros-harness/isolated.py` |
| Relay between two real machines | **Real**: a Humble workstation and a Jazzy workstation joined only by a userspace tailnet, 2026-12-23 (`tests/ros-harness/realhw.py`). 5 of 5 connects, about 10 s each; 3 of 3 changes on the robot's side repaired by the daemon in 33 to 59 s; 9 of 9 interruptions recovered, 7 to 39 s after the path or process was back; at most 43 of the unit's 128 tasks and 32 MB in the daemon. Recorded GO2 data (24 Mbit/s, 1400 messages/s) for 30 s, 2026-12-24: 41,711 messages, 4 missing, none changed, p95 20 to 22 ms at 38 ms round trip |
| Direct DDS between two real machines | **Real** machines, kernels and network, 2026-12-24 (`tests/ros-harness/realdds.py`): Humble workstation, Jazzy workstation, 8 of 8 connects without the relay, the same recorded data with at most 23 of 41,718 messages missing (what was on its way at the edges of the 30 s included) and none changed, data again 4 s after a 20 s cut. The two have no route to each other: a test program carried the datagrams one for one over the tailnet. An ordinary shared network between real machines was not available |
| Direct DDS over a real shared LAN or Wi-Fi, multicast between real machines, a real Jetson or robot, firewalld, Podman | **Not tested** |

See [TESTING.md](TESTING.md#ros-connect).
