#!/usr/bin/env python3
"""The transport modes between this computer and one real machine (options as
realconnect.py; read realdds.py first). Direct DDS runs over wan.py, because
the two share no network; the relay over the ordinary pinned SSH session.
Nothing is installed there, its ROS domain is one nobody uses, the "commands"
go to a listener that only writes them down.
"""
import argparse
import random
import shlex
import sys
import threading

import realdds as R
from realdds import *

ROOT = HERE.parent.parent
SRC = (ROOT / "tests/ros-transport/command.py").read_text()  # the environment may be a container without our files
NONE = "pgrep -f '^python3 -c .*[_]lablink_relay_' | wc -l"


def relays(c, far):
    return int(c.on(NONE, check=False).stdout or 0) + int(far.run(NONE.replace("pgrep", "pgrep -u $(id -u)")) or 0)


def used(part, c, far, v, want, bridge=0):
    t = v["transport"]; ok(part, f"in use: {want}", t["effective"] == want, (t, v["summary"], [(a["environment"], a["detail"][:200]) for a in v.get("attempts", [])]))
    n = relays(c, far); ok(part, f"relay processes on both machines: {bridge}", (n > 0) == bool(bridge), n)


def dropped(c):
    """What the relay itself reports for the benchmark's topics."""
    s = ((c.ros("status", "far").get("connections") or [{}])[0].get("relay") or {})
    return sum(n for t, n in (s.get("dropped_by") or {}).items() if "lablink_probe" in t), s.get("commands_lost"), s.get("lost_late")


LISTEN = """
import sys, time, rclpy
from rclpy.node import Node
from std_msgs.msg import String
rclpy.init(args=[]); n = Node('listener'); got = []
n.create_subscription(String, '/state', lambda m: got.append(int(m.data.split()[0])), 1000)
t = time.time()
while time.time() - t < float(sys.argv[1]): rclpy.spin_once(n, timeout_sec=0.1)
print('GOT', ' '.join(map(str, got)), flush=True)
"""


def stalled(c, far):
    """Ordinary topics, both ways, while the SSH path stands still: every
    missing message must be in LabLink's own counts. Its test topics are not in
    those, so the benchmark cannot answer this."""
    P = "stall"; far.run("pkill -u $(id -u) -f '^python3 node.py --ros-args'; true")
    far.run(f"cd {far.w} || exit 1; ({far.env()}; exec setsid nice -n 5 python3 talk.py --ros-args -r __node:=robot_talker) > talk.log 2>&1 < /dev/null & sleep 3")
    keys = ("dropped", "unknown", "commands_lost", "commands_unknown", "interruptions", "commands_read", "commands_confirmed"); st = lambda: {k: (c.ros("status", "far")["connections"][0]["relay"] or {}).get(k, 0) for k in keys}
    for i, sec in enumerate((A.stall, A.stall, 0.0)):
        a = st(); out = {}; run = lambda name, src, *x: threading.Thread(target=lambda: out.update({name: c.ll("ros", "exec", "far", "--", "python3", "-c", src, *x, timeout=90).stdout}))
        ts = [run("state", LISTEN, "26"), run("cmd", SRC, f"s{i}", "20")]; [t.start() for t in ts]; time.sleep(13)
        if sec:
            sh("docker", "pause", c.fwd); time.sleep(sec); sh("docker", "unpause", c.fwd)
        [t.join() for t in ts]; time.sleep(9); b = st(); d = {k: b[k] - a[k] for k in keys}
        got = [int(x) for x in out["state"].split("GOT", 1)[1].split()]; miss = max(got) - min(got) + 1 - len(set(got)); sent = int(out["cmd"].split("SENT", 1)[1].split()[0])
        ids = [l.split()[1] for l in far.run(f"grep '^CMD s{i}-' {far.w}/talk.log; true").splitlines()]; lost = sent - len(set(ids)); to_here = d["dropped"] - d["commands_lost"]
        note(P, f"path still for {sec} s", state_missing=miss, state_received=len(got), commands_sent=sent, commands_missing=lost, relay_says=d)
        ok(P, f"{sec} s: every missing state message is reported", miss <= to_here + d["unknown"] - d["commands_unknown"] or d["interruptions"], (miss, d)); ok(P, f"{sec} s: nothing twice", len(got) == len(set(got)) and len(ids) == len(set(ids)))
        # The first commands may precede the relay's subscription: `commands_read` counts what it saw.
        ok(P, f"{sec} s: every missing command is reported", d["commands_read"] - len(set(ids)) <= d["commands_lost"] + d["commands_unknown"] and lost - (sent - d["commands_read"]) <= d["commands_lost"] + d["commands_unknown"], (sent, len(set(ids)), d))
    far.run("pkill -u $(id -u) -f '^python3 talk.py'; true", check=False)


def bench(part, c, run, what, extra=""):
    r = c.ll("ros", "benchmark", "far", "--seconds", str(A.seconds), *extra.split(), "--json", timeout=200)
    try:
        v = json.loads(r.stdout); h = v["here"]
    except ValueError:
        return ok(part, f"benchmark {what}", False, r.stdout[-300:] + r.stderr[-300:])
    if v["transport"] == "relay":
        time.sleep(8); m, st = h["messages"], h.get("stream") or {}
        note(part, f"{what}: missing and reported", echoes_missing=m["lost"], stream_missing=(v["robot"].get("stream_sent") or 0) - st.get("arrived", 0), relay_reports=dropped(c))
    note(part, f"benchmark {what}", run=run, transport=v["transport"], round_trip_us=h["round_trip_us"], to_robot_us=h["to_robot_us"], clock_uncertainty_us=h["clock_uncertainty_us"], jitter_us=h["jitter_us"], messages=h["messages"], discovery_ms=h["discovery_ms"],
         stream=h.get("stream"), stream_sent=v["robot"].get("stream_sent"), cpu=[h["cpu_cores"], v["robot"]["cpu_cores"]], lablink_cpu=[h["lablink_cores"], v["robot"]["lablink_cores"]])
    return ok(part, f"benchmark {what}: nothing twice", not h["messages"]["duplicates"], h["messages"])


def main():
    far = Far(A); net = Net(); c = None; base = ["--overlay", A.overlay]
    conn = lambda *a: c.ros("connect", "far", *base, *a)
    try:
        far.alone(); far.stop(); far.carrier(); c = Near(net, far, "humble", A.bin); far.talker(); off = clocks(c, far); print("clock", off, flush=True); c.ready(far)
        P = "modes"
        r = c.ll("ros", "doctor", "far", "--json"); d = dict(json.loads(r.stdout), _rc=r.returncode)
        ok(P, "doctor ends with a verdict and says what is untested", d["_rc"] in (0, 11) and (d["native"]["tested"] or d["native"]["why"]), d["summary"]); note(P, "doctor", native=d["native"], causes=[(x.get("finding") or x["code"], x["side"], x["blocking"]) for x in d["causes"]])
        order = [] if "modes" not in A.parts else [m for i in range(A.runs) for m in random.sample(["dds", "direct", "relay"], 3)]
        for i, m in enumerate(order):
            far.alone(); t = time.time(); v = conn("--mode", m, *(["--allow", "relay", "--send", "/cmd"] if m == "relay" else ["--send", "none"])); note(P, f"connect {m}", seconds=round(time.time() - t, 1), state=v["state"], summary=v["summary"][:400])
            used(P, c, far, v, {"dds": "managed-dds"}.get(m, m), m == "relay")
            bench(P, c, i // 3, m); bench(P, c, i // 3, m + " with a stream", "--stream-size 60000 --stream-hz 15")
        if A.only_relay:
            far.alone(); v = conn("--mode", "relay", "--allow", "relay", "--send", "/cmd"); used(P, c, far, v, "relay", 1)
            for i in range(A.only_relay if A.parts != "stall" else 0):
                if A.stall:  # the SSH path stands still in the middle of the measurement
                    threading.Thread(target=lambda: (time.sleep(12), sh("docker", "pause", c.fwd), time.sleep(A.stall), sh("docker", "unpause", c.fwd)), daemon=True).start()
                bench(P, c, i, "relay with a stream", A.stream)
            if A.stall:
                stalled(c, far)
            if A.parts in ("relay", "stall"):
                return not [r for r in ROWS if r.get("ok") is False]
        P = "switch"
        far.run(f"cd {far.w} || exit 1; ({far.env()}; exec setsid nice -n 5 python3 talk.py --ros-args -r __node:=robot_talker) > talk.log 2>&1 < /dev/null & sleep 2")
        say = lambda tag, s: c.on(f"/ll/lablink ros exec far -- python3 -c {shlex.quote(SRC)} {tag} {s} >/tmp/{tag}.log 2>&1", detach=True, env=c.envs)
        v = conn("--mode", "relay", "--allow", "relay", "--send", "/cmd"); used(P, c, far, v, "relay", 1); say("a", 70); time.sleep(12)
        v = conn("--mode", "dds", "--send", "none"); used(P, c, far, v, "managed-dds"); say("b", 60); time.sleep(12)
        v = conn("--mode", "relay", "--allow", "relay"); used(P, c, far, v, "relay", 1); say("c", 12); time.sleep(18)
        rows = [l.split() for l in far.run(f"grep ^CMD {far.w}/talk.log").splitlines()]; ids = [r[1] for r in rows]; o = clocks(c, far); o = o[0] if isinstance(o, list) else o
        age = [(int(r[3]) - int(r[2])) / 1e9 - o for r in rows]; by = {t: sum(i.startswith(t) for i in ids) for t in "abc"}; note(P, "commands", by=by, oldest_s=round(max(age), 3))
        ok(P, "commands arrive over each transport", all(n > 20 for n in by.values()), by); ok(P, "none twice", len(ids) == len(set(ids)), len(ids) - len(set(ids))); ok(P, "none more than 1 s late", max(age) < 1.0, max(age))
        P = "no path"
        # SSH keeps its way; nothing else passes.
        c.on("for p in udp icmp; do iptables -I INPUT -i wan0 -p $p -j DROP; iptables -I OUTPUT -o wan0 -p $p -j DROP; done", root=True)
        for m in ("dds", "direct"):
            v = conn("--mode", m, "--allow", "relay"); ok(P, f"{m} fails and says why", v["_rc"] not in (0, 10) and any(x["blocking"] for x in v["causes"]), v["summary"]); used(P, c, far, v, None); note(P, m, summary=v["summary"])
        v = conn("--mode", "relay", "--allow", "relay"); used(P, c, far, v, "relay", 1)
        v = conn("--mode", "dds", "--send", "none"); used(P, c, far, v, None); time.sleep(12); ok(P, "and the relay stays off", relays(c, far) == 0, relays(c, far))
        v = c.ros("disconnect", "far"); time.sleep(3); ok(P, "nothing of LabLink's is left there", far.run("pgrep -u $(id -u) -fc '[_]lablink_'; true").strip() == "0")
    finally:
        far.run("pkill -u $(id -u) -f '^python3 talk.py'; true", check=False); c and c.close(); far.stop(); net.close(); clean()
    bad = [r for r in ROWS if r.get("ok") is False]; print(f"{sum(r.get('ok') is True for r in ROWS)} passed, {len(bad)} failed"); return not bad


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out", type=Path)
    for f in ("target", "host", "user", "pin", "far-ip", "near-ip", "workspace", "sock", "key", "clip", "overlay"):
        p.add_argument("--" + f, required=f != "clip")
    p.add_argument("--runs", type=int, default=3); p.add_argument("--parts", default="modes"); p.add_argument("--stall", type=float, default=0); p.add_argument("--stream", default="--stream-size 60000 --stream-hz 15"); p.add_argument("--only-relay", type=int, default=0); p.add_argument("--seconds", type=int, default=10); A = R.A = p.parse_args()
    clean(); budget(14, 14); sys.exit(not main())
