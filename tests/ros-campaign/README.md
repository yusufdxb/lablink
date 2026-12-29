# ROS Connect campaign

Many clients of different distributions against one simulated GO2 that
replays recorded sensor data with its real message types, rates and QoS.
Every client is a complete LabLink installation (own `lablinkd`,
configuration, state and SSH key) in its own network namespace.

**This is simulation.** Containers on one computer; `netem` for links; no
radio, no robot. `arm64.py` adds an emulated aarch64 userland, which says
nothing about speed. The real-machine tests are in `../ros-harness/realhw.py`.

| Script | Question |
|---|---|
| `smoke.py BIN` | Does one client of each kind connect and receive? 5 minutes; run it first |
| `matrix.py OUT` | Which distributions and DDS vendors work together at all (plain ROS, no LabLink) |
| `scenarios.py BIN OUT [part ...]` | `networks` (loss, latency, rate), `roaming` (DHCP, link, interface), `independence` (permissions, crashes, teardown), `robots` (no command reaches another robot), `messages` (missing or different definitions) |
| `scenarios.py ... slowclient` | One client on a bad link, or frozen, next to three good ones |
| `scale.py BIN OUT --transport native\|relay` | How many clients one robot serves, 1 to 64, and what gives out first |
| `arm64.py BIN OUT` | The robot's side on aarch64 (emulated) |
| `sim.py BIN OUT [part ...]` | A whole simulated robot (TurtleBot3, Gazebo, Nav2) used through LabLink, direct and by relay: goals, cancel, velocity, TF, map, LiDAR, services, RViz2; and the path, LabLink or Nav2 lost while it drives. What the robot did is read from the physics engine |
| `recorded.py BIN OUT CLIP ...` | Recorded hardware data unchanged, stamps included: every message that arrives is looked up in the recording, bit for bit |
| `crash.py OUT`, `crash_lablink.py BIN` | Which clients make a Cyclone DDS program on the robot die (plain ROS), and that LabLink never becomes one |
| `endurance.py BIN OUTDIR --hours 9` | Hours of use with four operators and random trouble; delivery, commands, goals and resources per round |

`sim.py` and `endurance.py` also need
`docker build -t lablink-ros-campaign:sim-humble sim` and
`sim/overlay.sh ~/.cache/llcamp/ws-sim`. Direct DDS between two real machines
is `../ros-harness/realdds.py`. `LLCAMP_CPUS=4` lowers the CPU limit when
others need the computer.

`BIN` is a directory with `lablink` and `lablinkd`, built against glibc 2.35
or older so that they run in every client (`LABLINK_MAX_GLIBC=2.35`).

## Prepare

1. `prepare.sh UNITREE_DIR` builds the images (one per distribution and one
   without ROS) and the Humble build of the Unitree messages.
2. A clip from your own recordings, read-only:
   `extract.py ~/.cache/llcamp/go2.clip --seconds 20 BAG.db3 ...`. Only the
   sensor topics named in `extract.py` are taken, whatever the bag holds.
   Clips hold recordings of a lab; they do not belong in git.
## Limits and safety

- Everything runs in `llcamp.slice` with hard CPU, memory and task limits, no
  swap and a low weight. Starting it needs `sudo -n systemctl`.
- Before each measurement the scripts wait until other programs use at most
  8 cores (`quiet()`): other work goes first, and numbers taken under its
  load mean nothing. `LLCAMP_QUIET=16` raises that, for the scenarios only. Each row records what the others used.
- Scripts run side by side with different `LLCAMP_ID` (1 to 9). Scaling runs
  need the computer for themselves.
- With the same id, one at a time: each begins and ends by removing every `llcamp`
  container and network, and nothing else.
- The replay publishes sensor topics only. The one command-like topic,
  `/sim_cmd`, exists in `scenarios.py` between containers.

## Reading the numbers

A share is the messages received divided by those the replay counted as
published in the same time. Latency is from the stamp the replay wrote to
reception, on one clock. `scale.py` reports the robot's CPU, its busiest
processes, the link and how long the campaign was throttled; when `throttled`
is not near zero the limit found is this computer's, a lower bound for the
robot.
