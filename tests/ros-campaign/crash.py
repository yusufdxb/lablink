#!/usr/bin/env python3
"""Which clients make a Cyclone DDS program on the robot's side die? Plain
ROS, no LabLink. Each case has a fresh "robot": the replay of recorded
sensor data (no commands), and what a client on another machine does.

  crash.py OUT.json [--clients lyrical:fast,...] [--robots humble:cyc,...] [--cases a,b] [--repeat N]
"""
import argparse
import sys

from camp import *

p = argparse.ArgumentParser(); p.add_argument("out"); p.add_argument("--clients", default="lyrical:fast,lyrical:cyc,jazzy:fast,humble:fast"); p.add_argument("--robots", default="humble:cyc,jazzy:cyc")
p.add_argument("--cases"); p.add_argument("--repeat", type=int, default=2); p.add_argument("--jobs", type=int, default=6); a = p.parse_args()
R = {"cyc": CYC, "fast": FAST}
NODE = "timeout 20 python3 -c 'import rclpy,time; rclpy.init(); n=rclpy.create_node(\"%s\"); time.sleep(3); n.destroy_node(); rclpy.shutdown()' 2>/dev/null; true"
SUB = "timeout 25 /ws/install/lib/llcamp/consumer $(($(date +%s) + 3)) {s} " + " ".join(f"{t}={TYPES[t]}" for t in ["/lowstate", "/utlidar/imu", "/scan"]) + " >/tmp/c.json 2>/dev/null"
CASES = {  # one shell line each, on the client
    "node": NODE % "a",
    "node, killed": "timeout -s KILL 4 python3 -c 'import rclpy; rclpy.init(); n=rclpy.create_node(\"a\"); rclpy.spin(n)' 2>/dev/null; true",
    "topic list": "timeout 15 ros2 topic list --no-daemon >/dev/null 2>&1; true",
    "topic echo": "timeout 8 ros2 topic echo --no-daemon /utlidar/imu sensor_msgs/msg/Imu >/dev/null 2>&1; true",
    "subscriber": SUB.format(s=6),
    "subscriber and node": "(" + SUB.format(s=12) + " &) ; sleep 4; " + NODE % "b",
    "two nodes": "(" + (NODE % "a").replace("sleep(3)", "sleep(9)") + ") & sleep 3; " + NODE % "b" + "; wait",
}
CASES = {k: v for k, v in CASES.items() if not a.cases or k in a.cases.split(",")}
clean(); budget(14, 14); net = Net(); rows = []
todo = [(*r.split(":"), *c.split(":"), k) for r in a.robots.split(",") for c in a.clients.split(",") for k in CASES for _ in range(a.repeat)]


def one(x):
    i, (rd, rv, cd, cv, case) = x; r = Robot(net, f"r{i}", 10 + i, rd, R[rv], 40 + i % 100, cpus=2, mem="800m")
    c = Machine(net, f"k{i}", f"{net.prefix}.2.{10 + i}", f"lablink-ros-campaign:{cd}", 2, "800m")
    try:
        r.on(f"cat > /tmp/run.sh <<'X'\nexport {r.env()}; . /opt/ros/{rd}/setup.bash; . /ws/install/setup.bash\n/ws/install/lib/llcamp/player /w/go2.clip > /tmp/player.log 2>/tmp/player.err; echo $? > /tmp/rc\nX")
        r.on("bash /tmp/run.sh", detach=True); time.sleep(4); ok = bool(r.on("pgrep -x player; true").stdout.strip())
        c.on(f"export ROS_DOMAIN_ID={r.domain} RMW_IMPLEMENTATION={R[cv]}; . /opt/ros/{cd}/setup.bash; . /ws/install/setup.bash; {CASES[case]}", check=False, timeout=80); time.sleep(2)
        rc = r.on("cat /tmp/rc 2>/dev/null; true").stdout.strip()
        return dict(robot=rd, robot_rmw=rv, client=cd, client_rmw=cv, case=case, started=ok, died=bool(rc), exit_code=rc or None, stderr=r.on("tail -c 500 /tmp/player.err; true").stdout[-500:])
    finally:
        c.close(); r.close()


for v in parallel(one, list(enumerate(todo)), a.jobs):
    rows.append(v)
for v in {(r["robot"], r["robot_rmw"], r["client"], r["client_rmw"], r["case"]): 0 for r in rows}:
    s = [r for r in rows if (r["robot"], r["robot_rmw"], r["client"], r["client_rmw"], r["case"]) == v]; d = [r for r in s if r["died"]]
    print(f"robot {v[0]:7} {v[1]:4} client {v[2]:7} {v[3]:4} {v[4]:20} program on the robot died {len(d)}/{len(s)} {('exit ' + d[0]['exit_code'] + ' ' + d[0]['stderr'].strip()[-90:]) if d else ''}")
Path(a.out).write_text(json.dumps(rows, indent=1)); clean(); sys.exit(any(r["died"] for r in rows))
