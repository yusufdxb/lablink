# ROS Connect on macOS

ROS Connect works from a Mac with Apple silicon as it does from Linux: the
same modes, checks, permissions and limits ([ROS.md](ROS.md),
[ROS_TRANSPORT.md](ROS_TRANSPORT.md)). This page says what is different.
LabLink itself needs none of it: devices, terminal, files and health work
without any ROS.

## Where ROS comes from

macOS has no ROS packages of its own. LabLink installs one, when a robot needs
it and you say so, from [RoboStack](https://robostack.github.io) by
[Pixi](https://pixi.sh). It is native arm64: no virtual machine, no Docker, no
Rosetta. Needs macOS 14.

```bash
lablink ros connect orin --allow download   # installs what the robot needs
lablink ros env list                        # what is there
lablink ros env install humble              # or beforehand; Ctrl-C and again is fine
lablink ros env repair humble
lablink ros env remove humble
lablink ros env shell humble                # a shell without any robot
lablink ros env use ~/my/env                # your own Pixi or Conda environment instead
lablink ros env forget humble               # back to LabLink's
```

In the app: **ROS Connect**, *ROS 2 on this Mac*, or the question that appears
when you connect.

- Everything is in `~/Library/Application Support/LabLink/ros`, about 460 MB
  for Humble and 600 MB for Jazzy, plus the downloaded packages. Removing the
  last environment removes them too. Nothing else changes: no shell file,
  Homebrew, system Python or Pixi environment of yours, and no administrator.
- Pixi's release and each package are pinned by SHA-256 in LabLink
  (`crates/lablink-ros/managed/`). RoboStack does not sign its packages; what
  is checked is that you get the ones LabLink was tested with.
- An environment is used only once it is complete and ROS has started in it
  with both kinds of DDS.
- The packages keep their own licences. LabLink ships none of them; your Mac
  downloads them from prefix.dev.

| | Humble | Jazzy | Kilted, Lyrical, Rolling |
|---|---|---|---|
| RoboStack has it for arm64 Macs | yes | yes | yes |
| LabLink installs it | yes | yes | no (Lyrical ran in a trial) |
| Cyclone DDS, Fast DDS | both | both | - |
| DDS security | Cyclone only | Cyclone only | - |

## What is different from Linux

- **The relay's local domain uses Cyclone DDS.** RoboStack builds Fast DDS for
  Humble and Jazzy without security, and the relay's keys are what keeps
  others out. Cyclone's receiving sockets are bound to every address, unlike
  Fast DDS's on Linux, so the keys alone decide. Programs without them, on
  this Mac or on the network, reach nothing (tested, see the qualification).
- **Local Network permission.** macOS asks whether LabLink may find devices on
  local networks, once for the app and once for its service. Until you answer
  it holds back the ROS that the app starts, so a first direct connection fails;
  allow it and connect again. A relay does not need it, nor does Tailscale.
  Commands you start in Terminal are exempt.
- **Firewall.** LabLink adds no rule to the macOS firewall and does not read
  it. If it is on, macOS may ask about `python3.12` when DDS first listens.
- **Sleep.** A relay ends during sleep and is started again after it. DDS
  programs of yours find the robot again by themselves.
- **No container** is used: its network would be the virtual machine's.

## Message packages of your own

```bash
lablink ros env build humble ~/ws          # a Colcon workspace with ~/ws/src
lablink ros connect go2 --overlay ~/ws/install/setup.bash
```

This installs a compiler and Colcon beside the environment. Tested with
`unitree_go`. macOS removes library paths from programs of its own: messages
from your packages are missing in what is started *through* one, as in
`timeout 5 ros2 topic echo ...` or a script that begins with
`#!/usr/bin/env python3`. Start those with `python3 script.py`.

## Limits

- A Mac is the operator, not the robot: LabLink on another computer cannot
  connect to ROS on a Mac by itself. Over native DDS a Mac publishes like any
  other computer.
- RViz, Gazebo and Nav2 themselves are not installed. RoboStack has RViz for
  an environment of your own (`lablink ros env use`).
- Macs with Intel processors: not built, not tested.

## For developers

`scripts/lock-ros-env.sh` renews the lock files;
`crates/lablink-ros/native/build-macos.sh humble|jazzy DIR` builds the compiled
relay for the Mac's end, which `scripts/package-macos.sh` takes from
`LABLINK_HELPERS_DIR`. `SROS 2` of Humble signs with a function that newer
`cryptography` versions lack; LabLink signs with the one SROS 2 uses from Jazzy
on (`keys.rs`).
