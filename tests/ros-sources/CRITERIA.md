# Any ROS 2 computer: acceptance criteria for v0.5.0

Registered 2026-12-29, before the first run. A criterion is not changed after
a result; a missed one is reported as missed. "Source" is the computer whose
ROS data is wanted: a robot, a workstation a robot is connected to, a
simulator, a computer that plays a bag.

A run that was skipped, interrupted or whose infrastructure failed is not a
pass. Failed runs stay in the ledger.

## What a source may look like

Each with the published 0.4.6 first (baseline), then with the candidate.

| Id | Source | Required |
|---|---|---|
| S1 | ROS only in a container on the host's network, as root; the SSH user may use Docker | Data arrives, or the result names the container and the step to take. Never "no ROS" |
| S2 | ROS built from source or installed in a prefix outside `/opt/ros`, nodes running | Data arrives |
| S3 | A workstation without nodes of its own that receives a robot's data on a second network | The robot's topics arrive here, or the result is not CONNECTED and says why |
| S4 | Nodes run by another user (a system service) in a domain that no file of the SSH user names | The right domain is used |
| S5 | Nothing publishes | Never presented as if data were arriving |
| S6 | Two ROS systems in two domains on one computer | Both are named; the user can choose |
| S7 | Playing a bag | Data arrives |

## Success is never overstated

| Id | Required |
|---|---|
| H1 | CONNECTED and LIMITED only if a message of the source's own topics, or if it has none a test message, arrived; which of the two is stated |
| H2 | SSH, a ping or a topic list alone is never a connection |
| H3 | A mode the user chose is never changed |

## Services, parameters and actions

| Id | Required |
|---|---|
| R1 | With DDS: service, parameter and action calls of `ros2` work |
| R2 | By relay: a service, a parameter and an action goal with feedback, result and cancel work when the user permitted them by name, on Humble and Jazzy |
| R3 | By relay, nothing that was not permitted by name reaches the source: 0 calls |
| R4 | A call that was under way when the session broke is never sent again; one older than 1 s when it would be sent is refused |

## First connection

| Id | Required |
|---|---|
| F1 | From the first start of the app to a live ROS message: under 120 s on a prepared network with a login at hand, typing included |
| F2 | Every manual step is listed |

## Regression

| Id | Required |
|---|---|
| G1 | Workspace tests, lints, format and dependency policy pass |
| G2 | The existing ROS suites (`ros-harness`, `ros-transport`, `ros-security`) pass on the packaged programs |
| G3 | The MOSAIC and GROOT compatibility test passes on the packaged programs |
| G4 | Latency of `dds` and `relay` within the limits of `tests/ros-transport/THRESHOLDS.md`, or, for the relay, not worse than 0.4.6 by more than 15 % at the median |
