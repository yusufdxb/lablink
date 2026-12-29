#!/usr/bin/env python3
"""A complete simulated robot, a TurtleBot3 in Gazebo with Nav2, driven
through LabLink over direct DDS and over the SSH relay.

  sim.py BIN OUT.json [--clients humble,none] [part ...]    parts: direct relay cut-direct cut-relay faults

What the robot did is read from the physics engine (sim/truth.py), never from
an action's answer. Velocity commands are numbered, so that each one can be
found again on the robot: late, twice or not at all. Everything runs in
containers on a network without a way out; no real robot is involved.

Prepare: docker build -t lablink-ros-campaign:sim-humble sim; sim/overlay.sh ~/.cache/llcamp/ws-sim
"""
import argparse
import math
import re
import traceback

from camp import *

IMAGE, OVER = "lablink-ros-campaign:sim-humble", WORK / "ws-sim"
ROWS, A = [], None
NATIVE = []
RELAY = ["--allow", "relay", "--for", "2h", "--send", "/cmd_vel", "--send", "/goal_pose"]
SUCCEEDED, CANCELED, ABORTED = 4, 5, 6


def save():
    Path(A.out).write_text(json.dumps(ROWS, indent=1))


def ok(part, what, cond, detail=""):
    ROWS.append(dict(part=part, check=what, ok=bool(cond), t=round(time.time(), 1), detail=str(detail)[:2500])); save()
    print(f"{'ok  ' if cond else 'FAIL'} [{part}] {what}{'' if cond else ': ' + str(detail)[:900]}", flush=True); return bool(cond)


def note(part, what, **v):
    ROWS.append(dict(part=part, measure=what, t=round(time.time(), 1), **v)); save(); print("     ", what, json.dumps(v)[:700], flush=True)


class Sim(Robot):
    def __init__(self, net, domain=40, **k):
        super().__init__(net, "tb3", image=IMAGE, domain=domain, cpus=8, mem="4g", **k)
        self.on(f"exec env {self.env()} GAZEBO_MASTER_URI=http://127.0.0.1:11345 bash /camp/sim/start.sh >/tmp/sim.log 2>&1", detach=True)
        self.ros("python3 /camp/sim/truth.py", "truth"); t = time.time()
        while time.time() - t < 180:
            s = self.on(f"export {self.env()}; . /opt/ros/humble/setup.bash; timeout 15 ros2 service call /bt_navigator/get_state lifecycle_msgs/srv/GetState 2>&1", check=False).stdout
            if "label='active'" in s and self.truth("p"):
                self.up_s = round(time.time() - t, 1); time.sleep(4); return
            time.sleep(2)
        raise RuntimeError("the simulation does not start: " + self.on("tail -30 /tmp/sim.log; cat /tmp/truth.log").stdout[-2500:])

    def truth(self, kinds="pcga", since=0.0, to=9e18):
        r = [json.loads(l) for l in self.on("cat /tmp/truth.jsonl 2>/dev/null; true").stdout.splitlines() if l.endswith("}")]
        return [x for x in r if x["k"] in kinds and since <= x["t"] <= to]

    def where(self):
        p = json.loads(self.on("tac /tmp/truth.jsonl | grep -m1 '\"k\": \"p\"'").stdout); return p

    def still(self, for_s=1.5, limit=40):
        """Wait until the body has not moved for a while."""
        t = time.time()
        while time.time() - t < limit:
            now = time.time(); p = self.truth("p", now - for_s)
            if len(p) > 10 and math.dist((p[0]["x"], p[0]["y"]), (p[-1]["x"], p[-1]["y"])) < 0.01 and abs(p[0]["yaw"] - p[-1]["yaw"]) < 0.02:
                return round(time.time() - t, 1)
            time.sleep(0.5)
        return None

    def stop(self):
        """Between tests, on the robot itself: no goal, no motion."""
        self.on(f"export {self.env()}; . /opt/ros/humble/setup.bash; timeout 20 ros2 service call /navigate_to_pose/_action/cancel_goal action_msgs/srv/CancelGoal '{{}}' >/dev/null 2>&1;"
                " timeout 20 ros2 topic pub -t 3 -r 5 /cmd_vel geometry_msgs/msg/Twist '{}' >/dev/null 2>&1; true"); return self.still()


class Operator(Client):
    def __init__(self, net, i, kind, robots, bins, **k):
        super().__init__(net, i, kind, robots, bins, cpus=3, mem="1500m", **k)
        self.overlay = str(OVER / "install/setup.bash")

    def do(self, robot, *args, timeout=200):
        r = self.ll("ros", "exec", robot.short, "--", "python3", str(OVER / "install/lib/remote.py"), *map(str, args), timeout=timeout)
        o = [json.loads(l[2:]) for l in r.stdout.splitlines() if l.startswith("@@")]
        return o[-1] if o else {"error": (r.stdout[-400:] + r.stderr[-600:]).strip()}

    def start(self, robot, *args, wait=0):
        """The same, in the background; read with `result`."""
        a = " ".join(shlex.quote(str(x)) for x in args); self.on("rm -f /tmp/bg.out")
        self.on(f"/ll/lablink ros exec {robot.short} -- env OP_WAIT={wait} python3 {OVER}/install/lib/remote.py {a} >/tmp/bg.out 2>/tmp/bg.err", detach=True, env=self.envs)

    def result(self, limit, last=True):
        t = time.time()
        while time.time() - t < limit:
            o = [json.loads(l[2:]) for l in self.on("cat /tmp/bg.out 2>/dev/null; true").stdout.splitlines() if l.startswith("@@") and l.endswith("}")]
            if o and (not last or set(o[-1]) - {"sent", "ready"} or "found" in o[-1]):
                return o[-1]
            time.sleep(0.3)
        return {"error": "no output: " + self.on("tail -c 500 /tmp/bg.err; true").stdout}


def machines(net, kind="none"):
    r = Sim(net); net.sims = getattr(net, "sims", []) + [r]
    c = Operator(net, 1, "sim" if kind == "humble" else kind, [r], A.bin); net.clients = getattr(net, "clients", []) + [c]; c.ready(r); return r, c


def moving(r, limit=30):
    return wait(lambda: r.where()["v"] > 0.08, limit)


def wait(f, limit, every=0.4):
    t = time.time()
    while time.time() - t < limit:
        if f():
            return round(time.time() - t, 1)
        time.sleep(every)
    return None


def status(c, r):
    v = c.ros("status", r.short); return v["_rc"], (v.get("connections") or [{}])[0]


def commands(r, sent, since):
    """What became of numbered commands on the robot."""
    got = {}
    for x in r.truth("c", since):
        if x["n"]:
            got.setdefault(x["n"], []).append(x["t"])
    s = dict(sent); age = sorted(got[i][0] - s[i] for i in s if i in got); order = [n for n, _ in sorted(((n, t[0]) for n, t in got.items()), key=lambda y: y[1])]
    return dict(sent=len(s), arrived=len(age), twice=sum(len(v) > 1 for v in got.values()), unknown=len(set(got) - set(s)), out_of_order=sum(a > b for a, b in zip(order, order[1:])),
                missing=[i for i in s if i not in got][:9], late_1s=sum(a > 1.0 for a in age), age_p50_ms=round(age[len(age) // 2] * 1e3, 1) if age else None, age_max_ms=round(age[-1] * 1e3, 1) if age else None)


def halted(ps, since):
    """Seconds until the body was within 1 cm of where it then stayed. The
    wheels' small vibration in the simulator is not motion."""
    far = [p["t"] for p in ps if math.dist((p["x"], p["y"]), (ps[-1]["x"], ps[-1]["y"])) > 0.01]
    return None if len(ps) < 20 or ps[-1]["t"] - (far[-1] if far else since) < 1 else round(max(0.0, (far[-1] if far else since) - since), 2)


def near(r, x, y):
    p = r.where(); return round(math.dist((p["x"], p["y"]), (x, y)), 3)


def system(part, kind, relay):
    """Everything an operator uses, once."""
    P = f"{part}/{kind}"; net = Net(f"{PRE}-{part[0]}{kind[0]}", f"10.{216 + ID}")
    try:
        r, c = machines(net, kind); quiet(14); note(P, "simulation", ready_s=r.up_s, others_cores=round(others_cores(), 1))
        if relay:
            r.isolate()
        v = c.connect(r, *(RELAY if relay else NATIVE)); e = v["environment"] or {}
        ok(P, "relay only: LIMITED, and it says that services and actions do not cross" if relay else "direct: connected", v["_rc"] == 10 and "service" in v["summary"].lower() if relay else v["_rc"] in (0, 10), (v["state"], v["summary"], v["causes"]))
        note(P, "connection", state=v["state"], summary=v["summary"], seconds=v["_s"], environment={k: e.get(k) for k in ("distro", "rmw", "domain", "multicast", "address", "interface")}, runtime=(e.get("runtime") or {}).get("kind"), causes=[x["code"] for x in v["causes"]])
        t = time.time(); s = c.do(r, "survey", 10); b, d = r.bytes()[1], time.time() - t
        if "error" in s:
            ok(P, "survey ran", False, s); return
        mine = r.on(f"export {r.env()}; . /opt/ros/humble/setup.bash; . /ws/install/setup.bash; timeout 60 python3 {'/camp/sim/remote.py'} survey 10").stdout
        o = json.loads([l for l in mine.splitlines() if l.startswith("@@")][-1][2:])
        note(P, "arrives here / on the robot itself", here=s["hz"], robot=o["hz"], tf_age_s=[s["tf_age_s"], o["tf_age_s"]], stamp_lag=[s["stamp_lag_simsec"], o["stamp_lag_simsec"]])
        for k in ("/odom", "/scan", "/tf", "/clock"):
            ok(P, f"{k}: at least 95 % of the robot's own rate", s["hz"].get(k, 0) >= 0.95 * o["hz"][k], (s["hz"], o["hz"]))
        ok(P, "map: the same cells as on the robot", s["map"] and s["map"] == o["map"], (s["map"], o["map"])); ok(P, "costmap arrives", s["hz"].get("/local_costmap/costmap", 0) > 0.5, s["hz"])
        ok(P, "TF map to base_scan resolves every time", s["tf_ok"] >= 45 and s["tf_failed"] == 0, (s["tf_ok"], s["tf_failed"])); ok(P, "no stamp goes backwards", not s["out_of_order"], s["out_of_order"])
        vis = lambda x: [i for i in x if not i.startswith("_") and "daemon" not in i and i not in ("remote_operator",) and not i.startswith("transform_listener")]
        if not relay:
            miss = {k: sorted(set(vis(o[k])) - set(s[k])) for k in ("topics", "nodes", "services", "actions")}
            miss = {k: [x for x in v if "remote_operator" not in x and "transform_listener" not in x] for k, v in miss.items()}
            ok(P, f"every topic, node, service and action is visible ({', '.join(str(len(s[k])) + ' ' + k for k in miss)})", not any(miss.values()), miss)
            q = c.do(r, "services").get("services", {}); ok(P, "services answer: map, lifecycle states, parameters, clear costmap", q and all(x.get("ok") for x in q.values()), q)
            ok(P, "and the values are right", q.get("/map_server/map", {}).get("value") == o["map"]["md5"] and q["/bt_navigator/get_state"]["value"] == "active" and q["/controller_server/get_parameters"]["value"] == 20.0, q); note(P, "service round trips", ms={k: x.get("ms") for k, x in q.items()})
            for x, y in ((0.55, -0.55), (0.55, 0.6)):
                t = time.time(); g = c.do(r, "nav", x, y, timeout=300); r.still(); n = near(r, x, y)
                ok(P, f"goal ({x}, {y}): succeeded, and the robot is there", g.get("status") == SUCCEEDED and n < 0.45, (g, n)); note(P, "goal", distance_m=n, seconds=round(time.time() - t, 1), feedback=g.get("feedback"))
            c.start(r, "nav", -1.8, -0.5, 4); mv = moving(r); g = c.result(60); k = [e["t"] for e in g.get("events", []) if e["e"] == "cancel-sent"]
            r.still(); ps = r.truth("p", k[0]) if k else []; halt = halted(ps, k[0]) if k else None; run = round(math.dist((ps[0]["x"], ps[0]["y"]), (ps[-1]["x"], ps[-1]["y"])), 3) if ps else None
            ok(P, "cancel while it drives: canceled, and the body stops within 2 s, away from the goal", mv is not None and g.get("status") == CANCELED and halt is not None and halt < 2 and near(r, -1.8, -0.5) > 0.5, (mv, g, halt, near(r, -1.8, -0.5))); note(P, "cancel", stopped_after_s=halt, distance_after_cancel_m=run)
            a = r.truth("a")[-1]["goals"]; ok(P, "the robot knows exactly the three goals sent", len(a) == 3, a)
        else:
            left = [x for x in s["services"] if "remote_operator" not in x and "transform_listener" not in x]; q = c.do(r, "services", timeout=300).get("services", {})
            ok(P, "services and actions: absent here, and calling one says so instead of hanging", not any(x.get("ok") for x in q.values()) and not s["actions"], (left, q)); g = c.do(r, "nav", 0.55, -0.55)
            ok(P, "an action goal is refused at once, not lost: no action server", "no action server" in g.get("error", "") and not r.truth("a", t), g)
            t = time.time(); g = c.do(r, "goalpose", 0.55, -0.55); mv = moving(r); done = wait(lambda: near(r, 0.55, -0.55) < 0.35, 90); r.still(); n = near(r, 0.55, -0.55); seen = r.truth("g", t)
            ok(P, "goal by topic (/goal_pose, as RViz sends it): arrives once, and the robot gets there", len(seen) == 1 and mv is not None and n < 0.45, (g, seen, n)); note(P, "goal by topic", distance_m=n, seconds=done, delivered_ms=round((seen[0]["t"] - g["sent"]) * 1e3) if seen and "sent" in g else None)
            c.do(r, "goalpose", -1.8, -0.5); moving(r); t = time.time()
            x = c.ll("exec", r.short, f"export {r.env()}; . /opt/ros/humble/setup.bash; timeout 20 ros2 service call /navigate_to_pose/_action/cancel_goal action_msgs/srv/CancelGoal '{{}}'"); r.still(); ps = r.truth("p", t)
            halt = halted(ps, t)
            ok(P, "cancel by `lablink exec` on the robot stops the body", "goals_canceling=[" in x.stdout and halt is not None and near(r, -1.8, -0.5) > 0.5, (x.stdout[-300:], x.stderr[-200:], halt)); note(P, "cancel by exec", stopped_after_s=halt)
        r.stop(); p0, t = r.where(), time.time(); v = c.do(r, "vel", 0.0, 0.5, 5, 20, 1000); r.still(); m = commands(r, v.get("sent", []), t)
        z = r.truth("p", t); turned = sum(abs((b["yaw"] - a["yaw"] + math.pi) % (2 * math.pi) - math.pi) for a, b in zip(z, z[1:]))
        ok(P, "velocity commands: each arrives once, in order, and the body turns by speed times time", m["arrived"] == m["sent"] > 90 and not m["twice"] and not m["out_of_order"] and not m["unknown"] and abs(turned - 2.5) < 0.4, (m, turned)); note(P, "velocity", **m, turned_rad=round(turned, 2), expected_rad=2.5)
        if kind == "humble":
            rviz(P, r, c)
        _, st = status(c, r); note(P, "connection at the end", state=st.get("state"), summary=st.get("summary"), relay=st.get("relay"), robot_mbit_s=round(r.bytes()[1] * 8 / 1e6 / max(1, time.time() - ROWS[0]["t"]), 2))
    finally:
        [x.close() for x in getattr(net, "clients", [])]; [x.close() for x in getattr(net, "sims", [])]; net.close()


def rviz(P, r, c):
    """RViz2 here, drawn by the CPU on a screen of its own, with Nav2's view."""
    c.on("Xvfb :9 -screen 0 1400x900x24 >/tmp/xvfb.log 2>&1", detach=True); time.sleep(1)
    c.on(f"/ll/lablink ros exec {r.short} -- env DISPLAY=:9 LIBGL_ALWAYS_SOFTWARE=1 QT_QPA_PLATFORM=xcb XDG_RUNTIME_DIR=/tmp rviz2 -d /opt/ros/humble/share/nav2_bringup/rviz/nav2_default_view.rviz --ros-args -p use_sim_time:=true >/tmp/rviz.log 2>&1", detach=True, env=c.envs)
    time.sleep(12); c.on("export DISPLAY=:9; for w in $(xdotool search --onlyvisible --name RViz); do xdotool windowmove $w 0 0 windowsize $w 1400 900; done", check=False); time.sleep(15); shot = f"{Path(A.out).with_suffix('')}-{P.replace('/', '-')}-rviz.png"
    c.on("DISPLAY=:9 import -window root /tmp/rviz.png", check=False); sh("docker", "cp", f"{c.name}:/tmp/rviz.png", shot, check=False)
    n = c.on("convert /tmp/rviz.png -unique-colors txt:- 2>/dev/null | wc -l", check=False).stdout.strip(); log = c.on("cat /tmp/rviz.log").stdout; alive = c.on("pgrep -x rviz2; true").stdout.strip()
    ok(P, "RViz2 runs and draws (see the picture)", alive and int(n or 0) > 60 and Path(shot).exists(), (n, log[-800:])); note(P, "rviz", colours=n, picture=shot, errors=[l for l in log.splitlines() if "ERROR" in l][:5])
    c.on("pkill -x rviz2; pkill Xvfb; true")


def cut(c, r, on):
    c.link("loss 100%" if on else None); r.link("loss 100%" if on else None)


def interrupted(part, relay):
    """The path is lost while the robot drives."""
    P = part; net = Net(f"{PRE}-{part[-1]}x", f"10.{216 + ID}")
    try:
        r, c = machines(net, "humble")
        if relay:
            r.isolate()
        v = c.connect(r, *(RELAY if relay else NATIVE)); ok(P, "connected", v["_rc"] in (0, 10), (v["state"], v["summary"]))
        c.ll("ros", "policy", r.short, "--interval", "60"); seq = 1000

        def back(limit=150):
            t1 = time.time() * 1000; return wait(lambda: (lambda x: x[0] in (0, 10) and x[1].get("checked_ms", 0) > t1 - 1000 and (not relay or (x[1].get("relay") or {}).get("up")))(status(c, r)), limit)
        # Teleoperation. The robot holds the last command: that is this
        # simulator, and what many real bases do without a watchdog.
        for gone in (0.4, 3, 8, 25):
            r.stop(); t = time.time(); before = (status(c, r)[1].get("relay") or {}).get("commands_lost", 0)
            c.start(r, "vel", 0.0, 0.3, gone + 14, 20, seq); up = wait(lambda: any(x["n"] >= seq for x in r.truth("c", t)), 30); time.sleep(4); t1 = time.time(); cut(c, r, True); time.sleep(gone); cut(c, r, False); t2 = time.time()
            o = c.result(90); time.sleep(3); m = commands(r, o.get("sent", []), t); s = dict(o.get("sent", [])); inside = [i for i, x in s.items() if t1 < x < t2]
            got = {x["n"]: x["t"] for x in r.truth("c", t) if x["n"]}; resumed = next((round(got[i] - t2, 2) for i in sorted(got) if i in s and s[i] > t2), None); old = sorted((round(got[i] - s[i], 2) for i in got if i in s and got[i] - s[i] > 1.0), reverse=True)
            spun = [p for p in r.truth("p", t1 + 0.6, t2) if abs(p["w"]) > 0.05]; ended = r.still(1.5, 20); st = status(c, r)[1]
            note(P, f"teleoperation, path gone for {gone} s", **m, sent_while_gone=len(inside), of_those_arrived=sum(i in got for i in inside), oldest_s=old[:3], first_new_command_after_s=resumed, body_moving_while_gone=round(len(spun) / 20, 1), stopped_at_the_end_s=ended, reported_lost=(st.get("relay") or {}).get("commands_lost", 0) - before if relay else None)
            ok(P, f"path gone for {gone} s: no command twice, none out of order, none that nobody sent", up is not None and not m["twice"] and not m["out_of_order"] and not m["unknown"], (up, m, o.get("error")))
            if relay:
                ok(P, f"path gone for {gone} s: nothing older than a second and its link delay is carried out", not old or old[0] < 1.6, old[:5])
            back(); seq += 2000
        # A goal is the robot's own business once it has it.
        goals = ((0.55, -0.55), (-1.8, -0.5), (0.55, 0.6))
        for gone, (x, y) in zip((5, 45), goals):
            r.stop(); t = time.time(); c.start(r, "goalpose" if relay else "nav", x, y); mv = moving(r); cut(c, r, True); t1 = time.time(); shown = None
            while time.time() < t1 + gone:
                if shown is None and status(c, r)[0] not in (0, 10):
                    shown = round(time.time() - t1, 1)
                time.sleep(0.5)
            cut(c, r, False); t2 = time.time(); rec = back(); there = wait(lambda: near(r, x, y) < 0.35, 90); o = c.result(130); r.still(); n = near(r, x, y); sent = len(r.truth("g", t)) if relay else len({g[0] for a in r.truth("a", t) for g in a["goals"]} - {g[0] for a in r.truth("a", 0, t) for g in a["goals"]})
            ok(P, f"goal, path gone for {gone} s while driving: the robot arrives, the goal exists once", mv is not None and there is not None and n < 0.45 and sent == 1, (mv, there, n, sent)); note(P, f"goal, path gone for {gone} s", distance_m=n, shown_as_lost_after_s=shown, recovered_after_s=rec, client_saw=o)
            if gone > 30:
                ok(P, "LabLink shows the loss while it lasts", shown is not None, status(c, r)[1].get("summary"))
            ok(P, f"path gone for {gone} s: usable again without a command", rec is not None, status(c, r)[1].get("summary"))
            if not relay:
                ok(P, f"path gone for {gone} s: the client's action does not claim a success that did not happen", o.get("status") in (None, SUCCEEDED) and not (o.get("status") == SUCCEEDED and n > 0.45), o)
        # Ordered while the path is gone.
        for gone in (3, 20):
            r.stop(); t = time.time(); before = (status(c, r)[1].get("relay") or {}).get("commands_lost", 0); x, y = (-1.8, -0.5) if near(r, -1.8, -0.5) > 0.8 else (0.55, -0.55)
            ids = {g[0] for a in r.truth("a") for g in a["goals"]}; c.start(r, "goalpose" if relay else "nav", x, y, *([] if relay else [0, 40]), wait=1.5)
            wait(lambda: "ready" in c.result(0.1, False), 20, 0.1); cut(c, r, True); time.sleep(gone); cut(c, r, False); rec = back(); o = c.result(70); time.sleep(4)
            new = [a for a in r.truth("a", t) for g in a["goals"] if g[0] not in ids]; seen = r.truth("g", t); at = (seen[0]["t"] if relay and seen else new[0]["t"] if new else None); ordered = o.get("sent") or next((e["t"] for e in o.get("events", []) if e["e"] == "sent"), None)
            late = round(at - ordered, 1) if at and ordered else None; st = status(c, r)[1]
            note(P, f"goal ordered while the path is gone for {gone} s", carried_out_after_s=late, reported_lost=(st.get("relay") or {}).get("commands_lost", 0) - before if relay else None, client_saw=o)
            if relay:
                ok(P, f"goal ordered while the path is gone for {gone} s: not carried out later", late is None or late < 1.6, (late, seen))
    finally:
        cut(net.clients[0], net.sims[0], False) if getattr(net, "clients", None) else None
        [x.close() for x in getattr(net, "clients", [])]; [x.close() for x in getattr(net, "sims", [])]; net.close()


def faults():
    """Programs that die while the robot drives, over the relay."""
    P = "faults"; net = Net(f"{PRE}-fx", f"10.{216 + ID}")
    try:
        r, c = machines(net, "humble"); r.isolate(); v = c.connect(r, *RELAY); ok(P, "connected", v["_rc"] == 10, v["summary"])
        up = lambda: (lambda x: x[0] == 10 and (x[1].get("relay") or {}).get("up"))(status(c, r)); pts = [(0.55, -0.55), (-1.8, -0.5)] * 3

        def drive(what, act, x, y):
            r.stop(); t = time.time(); c.do(r, "goalpose", x, y); mv = moving(r); pid = r.on("pgrep -f [c]omponent_container_isolated | head -1; true").stdout; act(); t1 = time.time(); down = wait(lambda: not up(), 25, 0.2); dt = wait(up, 120); arr = wait(lambda: near(r, x, y) < 0.35, 90); r.still()
            ok(P, f"{what} while driving: the goal exists once, the robot arrives, Nav2 was not touched", mv is not None and len(r.truth("g", t)) == 1 and near(r, x, y) < 0.45 and r.on("pgrep -f [c]omponent_container_isolated | head -1; true").stdout == pid, (mv, r.truth("g", t), near(r, x, y)))
            ok(P, f"{what}: the relay is back by itself", dt is not None, status(c, r)[1].get("summary")); note(P, what, shown_as_down_after_s=down, back_after_s=dt); t = time.time(); o = c.do(r, "vel", 0.0, 0.4, 2, 10, int(time.time()) % 100000 + 5000); m = commands(r, o.get("sent", []), t)
            ok(P, f"{what}: commands pass again, once each", m["arrived"] == m["sent"] > 15 and not m["twice"], (m, o.get("error"))); note(P, what + ": restarts", history=[h for h in (status(c, r)[1].get("relay") or {}).items() if h[0] in ("restarts", "error", "commands_lost")])
        drive("relay killed on the robot", lambda: r.on("pkill -9 -f '^python3 -c .*_lablink_relay_'; true"), *pts[0])
        drive("lablinkd killed and started", lambda: (c.on("pkill -9 lablinkd"), time.sleep(3), c.daemon()), *pts[1])
        drive("SSH session dropped by the robot", lambda: ok(P, "there was a session to drop", r.drop_ssh() > 0), *pts[2])
        r.stop(); c.do(r, "goalpose", *pts[3]); mv = moving(r); r.on("pkill -9 -f [c]omponent_container_isolated; true"); t = time.time(); time.sleep(15)
        s = c.do(r, "survey", 6); p = r.truth("p", t + 3); note(P, "Nav2 killed on the robot while driving", here=s.get("hz"), body_still_moves=max((q["v"] for q in p), default=None))
        ok(P, "Nav2 dead: its topics are withdrawn here, the robot's others keep arriving", mv is not None and s.get("hz", {}).get("/odom", 0) > 10 and not s["hz"].get("/local_costmap/costmap") and "/global_costmap/costmap" not in s.get("topics", []), (s.get("hz"), [x for x in s.get("topics", []) if "costmap" in x]))
        t = time.time(); o = c.do(r, "vel", 0.0, 0.0, 1, 10, 900000); time.sleep(2); ok(P, "and a stop by velocity command still stops the body", r.still() is not None, (commands(r, o.get("sent", []), t), r.truth("c", t)[-3:], [(p["x"], p["y"], p["yaw"]) for p in r.truth("p", time.time() - 3)][::10]))
    finally:
        [x.close() for x in getattr(net, "clients", [])]; [x.close() for x in getattr(net, "sims", [])]; net.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out"); p.add_argument("parts", nargs="*"); p.add_argument("--clients", default="humble,none"); A = p.parse_intermixed_args()
    clean(); budget(14, 14); parts = A.parts or ["direct", "relay", "cut-direct", "cut-relay", "faults"]
    todo = [(system, (q, k, q == "relay")) for q in parts if q in ("direct", "relay") for k in A.clients.split(",")] + [(interrupted, (q, q == "cut-relay")) for q in parts if q.startswith("cut")] + [(faults, ())] * ("faults" in parts)
    for f, a in todo:
        print("==", f.__name__, *a, "others use", quiet(14), "cores", flush=True)
        try:
            f(*a)
        except Exception as e:
            traceback.print_exc(); ok(a[0] if a else "faults", "ran", False, repr(e))
    clean(); bad = [x for x in ROWS if x.get("ok") is False]; print(f"{sum(1 for x in ROWS if x.get('ok'))} passed, {len(bad)} failed"); raise SystemExit(bool(bad))
