#!/usr/bin/env python3
"""Which distributions and DDS vendors really work together, with the
recorded GO2 messages: all 36 pairs, plain ROS, no LabLink involved.

Per pair: the share of messages that arrive, whether each side can list ROS
nodes while the other is there, whether it sees the other's node, and whether
the robot's program survives a second program on the client.

  matrix.py OUT.json [--robots humble:cyc,jazzy:cyc] [--clients lyrical:fast] [--repeat N] [--load CORES]

`--load`: this many cores are kept busy meanwhile, in the campaign's own slice.
"""
import argparse
import itertools
import json
import sys

from camp import *

D = ["humble", "jazzy", "lyrical"]
GRAPH = """import rclpy,time,json
rclpy.init(); n=rclpy.create_node("graph_%s"); time.sleep(2.5)
for _ in range(10): rclpy.spin_once(n,timeout_sec=.05)
try: print("G"+json.dumps(n.get_node_names()))
except Exception as e: print("G"+json.dumps("ERROR "+str(e)[:90]))
"""


def main(a):
    out = a.out; pick = lambda x: [(d, CYC if v == "cyc" else FAST) for d, v in (y.split(":") for y in x.split(","))] if x else list(itertools.product(D, (CYC, FAST)))
    robots, clis = pick(a.robots), pick(a.clients)
    clean(); budget(12, 12); net = Net(); rows = []
    if a.load:
        busy = Machine(net, "busy", f"{net.prefix}.3.10", "lablink-ros-campaign:humble", a.load, "300m")
        for _ in range(a.load):
            busy.on("exec sh -c 'while :; do :; done'", detach=True)
    servers = parallel(lambda x: Robot(net, f"s-{x[1][0]}-{'cyc' if x[1][1] == CYC else 'fast'}", 10 + x[0], x[1][0], x[1][1], 41 + x[0], cpus=2, mem="2g"),
                       list(enumerate(robots)))
    parallel(lambda r: r.play(), servers)
    clients = {(s.short, d): Machine(net, f"m-{s.short}-{d}", f"{net.prefix}.2.{10 + 3 * i + j}", f"lablink-ros-campaign:{d}", 2, "1g")
               for i, s in enumerate(servers) for j, d in enumerate(D) if d in {x for x, _ in clis}}
    topics = STATE + ["/utlidar/cloud", "/scan", "/camera/image_raw"]

    def one(s):
        res = []
        for k, (d, rmw) in enumerate(clis * a.repeat):
            others = quiet(16)
            c = clients[(s.short, d)]; env = f"ROS_DOMAIN_ID={s.domain} RMW_IMPLEMENTATION={rmw}"
            pre = f"export {env}; . /opt/ros/{d}/setup.bash; . /ws/install/setup.bash; "
            alone = s.on(f"export {s.env()}; . /opt/ros/{s.distro}/setup.bash; timeout 20 python3 -c '{GRAPH % 's'}' 2>/dev/null | grep ^G", check=False).stdout if k == 0 else None
            use = " ".join(f"{t}={TYPES[t]}" for t in topics); alive = lambda: bool(s.on("pgrep -x player; true").stdout.strip())
            if not alive():  # the pair before this one ended it
                s.play()
            c.on(pre + f"exec /ws/install/lib/llcamp/consumer $(($(date +%s) + 12)) 12 {use} >/tmp/c.json 2>/tmp/c.err", detach=True)
            time.sleep(6)
            theirs = s.on(f"export {s.env()}; . /opt/ros/{s.distro}/setup.bash; timeout 20 python3 -c '{GRAPH % 's'}' 2>/dev/null | grep ^G", check=False).stdout.strip()[1:]
            c.on("while pgrep -x consumer >/dev/null; do sleep 0.2; done", timeout=60)
            # A second program on the client, while a first one listens.
            c.on(pre + f"exec /ws/install/lib/llcamp/consumer $(($(date +%s) + 3)) 9 {use} >/dev/null 2>&1", detach=True); time.sleep(4); before = alive()
            ours = c.on(pre + f"timeout 20 python3 -c '{GRAPH % 'c'}' 2>/dev/null | grep ^G", check=False).stdout.strip()[1:]
            c.on("while pgrep -x consumer >/dev/null; do sleep 0.2; done", timeout=60); died = before and not alive()
            t = [l for l in c.on("cat /tmp/c.json").stdout.splitlines() if l.startswith("{")]
            got = json.loads(t[0]) if t else {"error": c.on("tail -3 /tmp/c.err").stdout[-200:]}
            share = judge(s, got, topics)
            j = lambda x: json.loads(x) if x else "ERROR no output"
            res.append(dict(robot_program_died=died, others_cores=others, load=a.load, late=got.get("late"), received={t: x["n"] for t, x in got.get("topics", {}).items()}, robot=s.distro, robot_rmw=s.rmw, client=d, client_rmw=rmw, share=share, error=got.get("error"),
                            robot_graph=j(theirs), client_graph=j(ours), robot_graph_alone=alone and j(alone.strip()[1:]),
                            client_sees_robot="go2_replay" in ours, robot_sees_client="client_consumer" in theirs))
        return res
    for r in parallel(one, servers, 6):
        rows += r
    Path(out).write_text(json.dumps(rows, indent=1))
    v = {CYC: "cyc", FAST: "fast"}
    for r in rows:
        low = {k: x if x is not None else "not measured" for k, x in r["share"].items() if (x or 0) < 0.95}
        print(f"{r['robot']:8}{v[r['robot_rmw']]:5}-> {r['client']:8}{v[r['client_rmw']]:5} data {'ok ' if not low else str(low)[:120]:4} client sees robot {str(r['client_sees_robot']):6}robot sees client {str(r['robot_sees_client']):6}"
              + (" ROBOT'S PROGRAM DIED" if r["robot_program_died"] else "") + (" ROBOT GRAPH BROKEN" if str(r["robot_graph"]).startswith("ERROR") else "") + (" client graph broken" if str(r["client_graph"]).startswith("ERROR") else ""))
    clean()


p = argparse.ArgumentParser(); p.add_argument("out"); p.add_argument("--robots"); p.add_argument("--clients")
p.add_argument("--repeat", type=int, default=1); p.add_argument("--load", type=int, default=0)
main(p.parse_args())
