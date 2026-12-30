# Transport modes: checklist for a physical robot

For whoever connects LabLink to a real robot for the first time, whatever the
robot is. No release waits for it: general functions are qualified without
robot hardware ([TESTING.md](TESTING.md)).

Nothing on this page has been done with a physical robot. Simulation, recorded data and ARM64
emulation do not stand in for any of it.

Before: the robot sits or hangs, a person holds the stop, no command topic is
named with `--send`, the robot's nodes are started by their owner. No step
restarts a robot program.

| # | Step | Passed when |
|---|---|---|
| 1 | `lablink ros doctor <robot>` over Ethernet, Wi-Fi and Tailscale | Native works or not is the same as `ros2 topic echo` shows by hand |
| 2 | `connect --mode dds` on each of the three | Messages both ways; no relay process on either machine; the robot's nodes have the same process ids as before |
| 3 | `ros benchmark` native, managed, relay, 5 runs each, interleaved | Measured on the robot; thresholds P1 to P4 of `tests/ros-transport/THRESHOLDS.md` |
| 4 | All topics of the robot at once, live | Rates within 5 % of those on the robot |
| 4a | `lablink ros doctor <robot>`: the finding `receive-buffer` against `sysctl net.core.rmem_max` read by hand on the robot, and the largest message its topics carry (`ros2 topic bw`) | The two agree, and the doctor changed nothing. If it uses Cyclone DDS and a topic exceeds about 250 kB, step 4 is measured by relay with 208 kB and, if the owner agrees, with 1048576 ([why](ROS_TRANSPORT.md#large-messages-and-cyclone-dds)) |
| 5 | Load on the robot during step 4 | Its control nodes keep their rates |
| 6 | Wi-Fi off, then on; Ethernet to Wi-Fi | Reported within a minute; recovers or says what is needed |
| 7 | Client isolation on the access point | `dds` fails and names it; nothing else starts |
| 7a | Disconnect, connect again, then `ros2 topic list -t` without other options | Exactly the topics and types the robot itself lists, in the first answer; an empty list is a failure |
| 8 | A command topic to a **receiver that is not a controller**, by relay, across an interruption; then `--mode dds` | None twice, none late; `--mode dds` is refused while the topic is named, and the relay goes on |
| 9 | Only then, with the stop in hand, motion at the lowest speed, by the owner's approval | The robot stops when commands end |
| 10 | `rollback` and `disconnect` | Files and firewall as before |
| 11 | A relay, then `--mode dds`; then `rollback` after a failed switch, a restart of LabLink, and Wi-Fi off and on, each with `dds` in force | `pgrep -f lablink_relay` (it finds the compiled program too) finds nothing on either machine; a rollback to the relay is refused |
