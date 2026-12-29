#!/usr/bin/env python3
"""Losses that are easy to overlook: does the relay's robot end say so?

Each case runs the real relay with real publishers and compares what it
reports with what is missing. "Said" is what it counts as lost, dropped or of
unknown fate; it may never be less than what is missing. With Fast DDS, which
does not show the numbers of what it lost, "unknown" stands for an occasion,
not a number of messages: there it must not be zero. The same where nobody
can tell what a publisher sent before it could be subscribed to ("belate").

  accounting_cases.py [DISTRO:RMW ...]      in containers, side by side
"""
import collections
import json
import os
import signal
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = ("stalls", "leaves", "ends", "latched", "joins", "besteffort", "belate", "again", "unread", "steer", "quiet")
FAST = "fastrtps" in os.environ.get("RMW_IMPLEMENTATION", "")


def inside(which):
    import relay_protocol as R
    import rclpy
    from rclpy.qos import DurabilityPolicy, QoSProfile, ReliabilityPolicy
    from rclpy.serialization import deserialize_message, serialize_message
    from std_msgs.msg import String
    rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
    q = lambda depth=10, be=False, tl=False: QoSProfile(depth=depth, reliability=ReliabilityPolicy.BEST_EFFORT if be else ReliabilityPolicy.RELIABLE, durability=DurabilityPolicy.TRANSIENT_LOCAL if tl else DurabilityPolicy.VOLATILE)
    l = R.Local(side="robot", send=["/cmd"], hex=os.urandom(8).hex()); names, ids, got, ack, stop = {}, {}, collections.defaultdict(list), [True], []; seen_gaps = [0]; last = {}

    def far():
        k = total = 0; beat = 0.0
        while not stop:
            fs = l.frames[k:]; k += len(fs)
            for kind, b in fs:
                if kind == R.OFFER:
                    i, n = json.loads(b)[:2]; names[i] = n; ids[n] = i; l.put(R.WANT, struct.pack("<I", i))
                elif kind == R.DATA:
                    total += len(b); i, _, n = struct.unpack_from("<IdQ", b); seen_gaps[0] += n - last.get(i, 0) - 1; last[i] = n; a, m = deserialize_message(b[20:], String).data.split(":")[:2]; got[a].append(int(m))
            if ack[0]:
                l.put(R.ACK, struct.pack("<QQQ", total, 0, 0))
            if time.time() - beat > 0.5:
                beat = time.time(); l.put(R.PING, struct.pack("<d", R.clock()))
            time.sleep(0.02)
    threading.Thread(target=far, daemon=True).start()

    def publisher(name, **k):
        n = rclpy.create_node(name); p = n.create_publisher(String, "/t", q(**k)); e = time.time() + 8
        while p.get_subscription_count() < 1 and time.time() < e:
            time.sleep(0.02)
        time.sleep(0.5); return n, p

    def send(p, tag, a, b, hz=0.0, size=1):
        t = time.time()
        for i in range(a, b + 1):
            p.publish(String(data=f"{tag}:{i}:" + "x" * size))
            if hz and (d := t + (i - a + 1) / hz - time.time()) > 0:
                time.sleep(d)

    def said():
        d = [json.loads(b) for k, b in l.frames if k == R.LOAD]; d = d[-1] if d else {}
        return d, d.get("lost", 0) + max(d.get("dropped", 0), seen_gaps[0] - d.get("unwanted", 0)) + d.get("unsure", 0) + d.get("open", 0)
    freeze = lambda s: (os.kill(l.p.pid, signal.SIGSTOP), time.sleep(s), os.kill(l.p.pid, signal.SIGCONT))
    sent, worst, note, exact = {}, None, "", False
    if which in ("stalls", "quiet"):  # still 0.4 s of every 1.4 s; or never
        n, p = publisher("a"); t = threading.Thread(target=send, args=(p, "A", 1, 24000, 1000)); t.start(); time.sleep(3)
        for k in range(12):
            freeze(0.4) if which == "stalls" else time.sleep(0.4); time.sleep(1.0)
        # While it goes on, not only afterwards: half of it at the least.
        g = got["A"][:]; holes = g[-1] - len(g); note = f"meanwhile {holes} missing, said {said()[1]}"; worst = said()[1] >= 0.4 * holes
        t.join(); time.sleep(9); sent = {"A": 24000}; exact = not FAST
    elif which == "leaves":  # the listener leaves 1.5 s after a stall
        n, p = publisher("a"); t = threading.Thread(target=send, args=(p, "A", 1, 5000, 1000)); t.start(); time.sleep(1); freeze(0.8 if FAST else 1.5); time.sleep(1.5); l.put(R.UNWANT, struct.pack("<I", ids["/t"])); t.join(); time.sleep(3); sent = {"A": max(got["A"])}
    elif which in ("ends", "latched"):  # the link is full, and the publisher ends
        ack[0] = False; n, p = publisher("a", depth=5000 if which == "ends" else 10, tl=which == "latched"); send(p, "A", 1, 8, 40, 200000); time.sleep(0.1 if which == "ends" else 2); n.destroy_node(); time.sleep(3); ack[0] = True; time.sleep(5); sent = {"A": 8}
    elif which == "joins":  # a publisher that came later, its beginning lost
        n, p = publisher("a"); time.sleep(3); m, r = publisher("b", depth=5000); ts = [threading.Thread(target=send, args=(x, y, 1, 3000)) for x, y in ((p, "A"), (r, "B"))]; [t.start() for t in ts]; [t.join() for t in ts]; time.sleep(1); send(p, "A", 3001, 3050, 100); send(r, "B", 3001, 3050, 100); time.sleep(9); sent = {"A": 3050, "B": 3050}; exact = not FAST
    elif which == "besteffort":  # a best-effort publisher joins a reliable topic
        n, p = publisher("a"); time.sleep(1); m = rclpy.create_node("b"); r = m.create_publisher(String, "/t", q(be=True)); time.sleep(3)
        for i in range(1, 201):
            send(p, "A", i, i); send(r, "B", i, i); time.sleep(0.05)
        time.sleep(9); sent = {"A": 200, "B": 200}; note = f"of B arrived {len(got['B'])}"; worst = len(got["B"]) > 150
    elif which == "belate":  # the same just after a stall, and it sends at once
        n, p = publisher("a"); time.sleep(1); freeze(0.8 if FAST else 1.2); time.sleep(1.2); m = rclpy.create_node("b"); r = m.create_publisher(String, "/t", q(be=True)); time.sleep(0.15)
        for i in range(1, 201):
            send(p, "A", i, i); send(r, "B", i, i); time.sleep(0.05)
        time.sleep(9); sent = {"A": 200, "B": 200}; note = f"of B arrived {len(got['B'])}"; worst = len(got["B"]) > 80  # it takes a scan and a new subscription
    elif which == "again":  # after a re-offer the listener leaves and comes back
        n, p = publisher("a"); time.sleep(1); m = rclpy.create_node("b"); r = m.create_publisher(String, "/t", q(be=True)); go = [1]

        def both():
            i = 0
            while go:
                i += 1; send(p, "A", i, i); send(r, "B", i, i); time.sleep(0.01)
        t = threading.Thread(target=both); t.start(); time.sleep(9); before = said()[0]["lost"]; l.put(R.UNWANT, struct.pack("<I", ids["/t"])); time.sleep(1); l.put(R.WANT, struct.pack("<I", ids["/t"])); time.sleep(12); go.clear(); t.join(); time.sleep(6); after = said()[0]["lost"]; sent = {}; note = f"lost before the listener left {before}, after it came back {after}"; worst = after - before <= 3 and len(got["B"]) > 1000
    elif which == "steer":  # the listener of 40 topics leaves while commands pass
        n = rclpy.create_node("a"); many = [n.create_publisher(String, f"/s{i}", q()) for i in range(40)]; came = []; n.create_subscription(String, "/cmd", lambda m: came.append((int(m.data), time.time())), 50)
        e = time.time() + 12
        while time.time() < e and not all(x.get_subscription_count() for x in many):
            time.sleep(0.1)
        l.put(R.OFFER, json.dumps([900, "/cmd", R.STRING, False, False]).encode()); time.sleep(2); t = time.time()
        for i in range(160):
            l.put(R.DATA, R.head(900) + serialize_message(String(data=str(i)))); [x.publish(String(data=f"{k}:{i + 1}:")) for k, x in enumerate(many)]
            if i == 60:
                [l.put(R.UNWANT, struct.pack("<I", ids[f"/s{k}"])) for k in range(40)]
            while time.time() < t + (i + 1) / 20:
                rclpy.spin_once(n, timeout_sec=0.005)
        gap = max(b[1] - a[1] for a, b in zip(came, came[1:])); note = f"{len(came)} of 160 commands, longest silence {gap:.2f} s"; worst = len(came) == 160 and gap < 0.5; time.sleep(8); sent = {}
    elif which == "unread":  # everything a publisher sends falls into a stall, and it ends
        n, p = publisher("a"); send(p, "A", 1, 50, 50); m, r = publisher("b", depth=1); t = threading.Thread(target=lambda: (time.sleep(0.2), send(r, "B", 1, 60000, 0, 50), send(p, "A", 51, 60, 50))); os.kill(l.p.pid, signal.SIGSTOP); t.start(); t.join() if not FAST else time.sleep(0.8); os.kill(l.p.pid, signal.SIGCONT); t.join(); m.destroy_node(); send(p, "A", 61, 200, 50); time.sleep(9); sent = {"A": 200, "B": 60000}
    d, total = said(); missing = sum(v - len(set(got[k])) for k, v in sent.items()); twice = sum(len(v) - len(set(v)) for v in got.values()); died = l.p.poll() is not None
    # The documented limit: it lost a publisher without a word.
    limit = FAST and which in ("joins", "unread") and "can miss some" in d.get("uncounted", ""); note += " (more than Fast DDS noticed: its documented limit)" if limit and total < missing and not d.get("unsure") else ""
    ok = not twice and worst is not False and (total >= missing or limit or bool(d.get("uncounted")) and not FAST or (FAST or which == "belate") and d.get("unsure", 0) > 0) and (not exact or d["lost"] + d["dropped"] == missing or d["unsure"] and total >= missing) and (died is False or FAST and any("stood still" in e for e in l.err)) and (which != "quiet" or missing == total == 0)
    print(f"{'ok  ' if ok else 'FAIL'} {os.environ['ROS_DISTRO']:8}{os.environ['RMW_IMPLEMENTATION'][4:8]} {which:11} missing {missing}: said {total} (lost {d.get('lost')}, on the link {d.get('dropped')}, unknown {d.get('unsure')}, open {d.get('open')}) {note} {'ended itself ' if died else ''}{'' if ok else json.dumps([d, l.err[-3:], {k: [len(v), v[:1], v[-1:]] for k, v in got.items()}])}", flush=True); stop.append(1); l.stop(); os._exit(not ok)


if __name__ == "__main__":
    if "--inside" in sys.argv:
        inside(sys.argv[2])
    todo = [x.split(":") for x in sys.argv[1:]] or [(d, r) for d in ("humble", "jazzy", "lyrical") for r in ("rmw_cyclonedds_cpp", "rmw_fastrtps_cpp")]
    ps = []; bad = 0
    # The cases of one container share its processors, not its ROS domain.
    for d, r in todo:
        run = " & ".join(f"ROS_DOMAIN_ID={i + 1} python3 /h/accounting_cases.py --inside {c} 2>/dev/null" for i, c in enumerate(CASES))
        ps.append(subprocess.Popen(["docker", "run", "--rm", "--network", "none", "--cpus", "6", "--memory", "3g", "--shm-size", "1g", "-v", f"{HERE}:/h:ro", "-v", f"{HERE.parent.parent}/crates/lablink-ros/src/py:/src:ro", f"lablink-ros-campaign:{d}", "bash", "-c",
                                    f". /opt/ros/{d}/setup.bash; export RMW_IMPLEMENTATION={r} PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/h:$PYTHONPATH; {run} & wait"], stdout=subprocess.PIPE, text=True))
    for p in ps:
        o = [x for x in p.communicate()[0].splitlines() if x.startswith(("ok", "FAIL"))]; print("\n".join(sorted(o)), flush=True); bad += sum(x.startswith("FAIL") for x in o) + len(CASES) - len(o)
    print("failed:", bad); sys.exit(bool(bad))
