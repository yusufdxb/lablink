#!/usr/bin/env python3
"""Does LabLink ever set up what crash.py found? A Lyrical computer without
Cyclone DDS and without a container engine, permission given for everything.

  crash_lablink.py BIN     fails if a program on a robot dies, or if LabLink
                           joins a robot of another distribution
"""
import sys

from camp import *

clean(); budget(12, 8); net = Net(); bad = 0


def one(x):
    i, distro, rmw, joins = x; r = Robot(net, f"r{i}", 10 + i, distro, rmw, 40 + i, cpus=2, mem="1g"); r.play(); alive = lambda: bool(r.on("pgrep -x player; true").stdout.strip())
    c = Client(net, i, "lyrical", [r], sys.argv[1]); c.on("apt-get remove -y ros-lyrical-rmw-cyclonedds-cpp >/dev/null 2>&1", root=True)
    c.envs = [e for e in c.envs if not e.startswith("PATH=")] + ["PATH=/usr/local/bin:/usr/bin:/bin"]; c.overlay = "/ws/install/setup.bash"; c.ready(r)
    v = c.connect(r, "--allow", "cross-distro"); works = v["_rc"] in (0, 10); hint = " ".join(x["hint"] or "" for x in v["causes"])
    if works:
        with cf.ThreadPoolExecutor(1) as ex:
            f = ex.submit(c.consume, r, ["/lowstate", "/utlidar/imu", "/scan"], 14); time.sleep(5)
            c.ll("ros", "exec", r.short, "--", "python3", "-c", "import rclpy,time; rclpy.init(); n=rclpy.create_node('second'); time.sleep(3)"); f.result()
    return distro, rmw, joins, works, alive(), "crash" in hint, v["state"]


for d, m, joins, works, alive, said, state in parallel(one, [(1, "humble", CYC, False), (2, "jazzy", CYC, False), (3, "lyrical", CYC, True), (4, "humble", FAST, False)], 4):
    good = alive and works == joins and (joins or said); bad += not good
    print(f"{'ok  ' if good else 'FAIL'} Lyrical on Fast DDS, robot {d} {m}: {state}, robot's program {'alive' if alive else 'DEAD'}{', says why' if said else ''}")
clean(); sys.exit(bool(bad))
