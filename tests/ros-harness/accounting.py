#!/usr/bin/env python3
"""Does the relay know exactly what DDS lost before it could read it?

Real publishers number their messages; the robot's end of the relay is frozen
(SIGSTOP) for a while, publishers stop, restart and share topics meanwhile.
What arrived is compared with what was published and with what the relay says
is lost. Each ROS version and DDS in a container without a network.

  tests/ros-harness/accounting.py [DISTRO:RMW ...]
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
# topic: (rate, bytes, reliable, publishers, what happens to the first publisher while the relay stands still)
TOPICS = {"/be": (500, 1000, False, 1, None), "/rel": (500, 1000, True, 1, None), "/two": (100, 200, False, 2, None),
          "/tworel": (100, 200, True, 2, None), "/big": (15, 200000, True, 1, None), "/quiet": (20, 100, True, 1, None),
          "/end_rel": (100, 200, True, 1, "stop"), "/end_be": (200, 1000, False, 1, "stop"), "/again": (100, 200, True, 1, "restart")}
# With Fast DDS the relay must end itself after the last one, and say why.
FAST = "fastrtps" in os.environ.get("RMW_IMPLEMENTATION", "")
STALLS = [(5, 0.3), (8, 0.7 if FAST else 1.0), (12, 3.0)]
END = 20


def publisher():
    """What one process publishes, and a log of every number."""
    import rclpy
    from rclpy.qos import QoSProfile, ReliabilityPolicy
    from std_msgs.msg import String
    names = sys.argv[2].split(","); tag = sys.argv[3]; begin = float(sys.argv[4]); rclpy.init(); n = rclpy.create_node("p" + tag)
    ps = {t: [n.create_publisher(String, t, QoSProfile(depth=10, reliability=ReliabilityPolicy.RELIABLE if TOPICS[t][2] else ReliabilityPolicy.BEST_EFFORT)), 0] for t in names}
    late = time.time() + 8  # a message sent before anybody listens is nobody's loss
    while any(p[0].get_subscription_count() < 1 for p in ps.values()) and time.time() < late:
        time.sleep(0.02)
    time.sleep(0.3); begin = begin or time.time(); log = open(f"/tmp/pub-{tag}", "w", buffering=1); print("ready", flush=True)
    while time.time() < begin:
        time.sleep(0.01)
    while time.time() < begin + END:
        t = min(names, key=lambda t: (ps[t][1] + 1) / TOPICS[t][0]); p = ps[t]; d = begin + (p[1] + 1) / TOPICS[t][0] - time.time()
        # Publishers that end do so in the middle of the longest stall.
        if TOPICS[t][4] and tag.startswith("e") and time.time() > begin + 13.5:
            names.remove(t)
            if not names:
                break
            continue
        if d > 0:
            time.sleep(d)
        p[1] += 1; log.write(f"{t} {p[1]}\n"); p[0].publish(String(data=f"{tag}:{p[1]}:" + "x" * TOPICS[t][1]))
    time.sleep(0 if tag.startswith("e") else 2)
    if tag == "e0":
        time.sleep(4)  # it says nothing more, but is still there
    os._exit(0)


def inside():
    from rclpy.serialization import deserialize_message
    from std_msgs.msg import String

    import relay_protocol as R
    # The same program, but it names all topics, not the worst five.
    src = Path("/src/relay.py").read_text(); assert src.count("key=lambda x: -x[1])[:5])") == 1
    Path("/tmp/relay.py").write_text(src.replace("key=lambda x: -x[1])[:5])", "key=lambda x: -x[1])[:99])")); R.RELAY = "/tmp/relay.py"
    l = R.Local(side="robot", hex="a" * 16); got = collections.defaultdict(list); names, total, stop = {}, [0], []

    def answer():  # as the other end would: want everything, acknowledge
        k = 0
        while not stop:
            fs = l.frames[k:]; k += len(fs)
            for kind, b in fs:
                if kind == R.OFFER:
                    i, name = json.loads(b)[:2]; names[i] = name
                    if name in TOPICS:
                        l.put(R.WANT, struct.pack("<I", i))
                elif kind == R.DATA:
                    total[0] += len(b); i, _, n = struct.unpack_from("<IdQ", b); m = deserialize_message(b[20:], String).data.split(":", 2); got[names[i]].append((m[0], int(m[1]), n))
            l.put(R.ACK, struct.pack("<QQQ", total[0], 0, 0)); time.sleep(0.02)
    threading.Thread(target=answer, daemon=True).start(); threading.Thread(target=lambda: [l.put(R.PING, struct.pack("<d", R.clock())) or time.sleep(0.5) for _ in range(200) if not stop], daemon=True).start()
    begin = time.time() + 9; me = [sys.executable, __file__, "--publisher"]
    who = {"a": ["/be", "/rel"], "b": ["/two", "/tworel", "/big", "/quiet"], "c": ["/two", "/tworel"], "e0": ["/end_rel", "/end_be"], "e1": ["/again"]}
    ps = [subprocess.Popen(me + [",".join(v), k, str(begin)], stdout=subprocess.DEVNULL) for k, v in who.items()]
    c0 = time.time(), sum(os.times()[2:4]); cpu = lambda: sum(int(x) for x in open(f"/proc/{l.p.pid}/stat").read().rsplit(")", 1)[1].split()[11:13]) / os.sysconf("SC_CLK_TCK")
    time.sleep(begin + 1 - time.time()); u = cpu()
    for at, sec in STALLS:
        time.sleep(max(0, begin + at - time.time())); u += 0; os.kill(l.p.pid, signal.SIGSTOP)
        if sec > 2:  # a new process takes over /again
            time.sleep(sec / 2 + 0.2); q = subprocess.Popen(me + ["/again", "f", "0"], stdout=subprocess.DEVNULL); time.sleep(sec / 2 - 0.2)
        else:
            time.sleep(sec)
        os.kill(l.p.pid, signal.SIGCONT)
    time.sleep(begin + END + 6 - time.time()); u = 0 if FAST else (cpu() - u) / (END + 5); q.kill(); time.sleep(3); stop.append(1)
    load = [json.loads(b) for k, b in l.frames if k == R.LOAD][-1]; bad = 0; missing = {}; unread = {}
    for f in Path("/tmp").glob("pub-*"):
        tag = f.name[4:]; pub = collections.defaultdict(int)
        for x in f.read_text().split("\n"):
            if x.count(" ") == 1:
                pub[x.split()[0]] = int(x.split()[1])
        for t, last in pub.items():
            have = [n for g, n, _ in got[t] if g == tag]
            if not have:
                unread[t, tag] = last; continue
            last = max(have) if FAST else last
            missing[t, tag] = last - len(set(have)); bad += len(have) != len(set(have)) or have != sorted(have)
    lost = sum(missing.values()); numbers = all([x[2] for x in v] == list(range(1, len(v) + 1)) or load["dropped"] or FAST for v in got.values()); unsure = load["unsure"]; link = load["dropped"]
    # With Fast DDS the relay ends right after the stall: what it dropped from
    # its queue in that moment is in no report of its own; the other end sees
    # the hole in the numbers and counts it.
    # A publisher that ended while the relay stood still: what it sent after
    # its last message that arrived nobody can count, unless it was reliable
    # and lived on (one more: /again's last publisher is killed after it noted
    # a number and before it published it) (Cyclone DDS shows its last number, Fast DDS does not).
    open_ends = [("/end_be", "e0"), ("/again", "e1")] * (not FAST); tail = {}
    for t, g in open_ends:
        last = max(n for x, n, _ in got[t] if x == g); tail[t] = sum(1 for x in Path(f"/tmp/pub-{g}").read_text().splitlines() if x.split()[0] == t) - last
    counted = load["lost"] + link; rest = lost - counted; said = load["dropped_by"]
    topics = {t: (sum(v for (x, _), v in missing.items() if x == t), said.get(t, 0)) for t in TOPICS if not TOPICS[t][4]}
    ok = not bad and not (set(unread) - ({('/again', 'f')} if FAST else set())) and numbers and lost > (20 if FAST else 100) and (FAST or not load["uncounted"]) and (FAST or not l.err[1:]) and (all(a == b for a, b in topics.values()) or os.environ["ROS_DISTRO"] == "humble" and FAST and unsure >= len([1 for a, b in topics.values() if a != b])) and (0 <= rest <= sum(tail.values()) + 1 or os.environ["ROS_DISTRO"] == "humble" and FAST and unsure and rest > 0) and (not FAST or l.p.poll() is not None and any("stood still" in e for e in l.err)) and (rest == 0 or unsure > 0)
    more = "" if ok else " missing, said: " + json.dumps({t: v for t, v in topics.items() if v[0] != v[1]}) + json.dumps([bad, numbers, load["unwanted"], [(t, [(a, b) for a, b in zip(v, v[1:]) if a[0] == b[0] and b[1] <= a[1]][:3]) for t, v in got.items()], str(missing), load["uncounted"], load["problems"], l.err[:3]])
    print(f"{'ok  ' if ok else 'FAIL'} {os.environ['ROS_DISTRO']:8} {os.environ['RMW_IMPLEMENTATION']:20} missing {lost}, counted as lost {load['lost']} + {link} on the link, not countable {rest}, for which it says unknown: {unsure} (ends during the stall: {tail}) | "
          f"{sum(map(len, got.values()))} read, {u:.2f} cores, {l.rss()} MB, {load['delayed']} late, {load['reordered']} reordered, {load['doubled']} twice{more}", flush=True)
    os._exit(not ok)


if __name__ == "__main__":
    if "--publisher" in sys.argv:
        publisher()
    if "--inside" in sys.argv:
        inside()
    todo = [x.split(":") for x in sys.argv[1:]] or [(d, r) for d in ("humble", "jazzy", "lyrical") for r in ("rmw_cyclonedds_cpp", "rmw_fastrtps_cpp")]
    ps = [subprocess.Popen(["docker", "run", "--rm", "--network", "none", "--cpus", "3", "--memory", "2g", "--shm-size", "512m", "-v", f"{HERE}:/h:ro", "-v", f"{HERE.parent.parent}/crates/lablink-ros/src/py:/src:ro", f"lablink-ros-campaign:{d}",
                            "bash", "-c", f"exec 2>/tmp/err; . /opt/ros/{d}/setup.bash; export RMW_IMPLEMENTATION={r} PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/h:$PYTHONPATH; exec python3 /h/accounting.py --inside"]) for d, r in todo]
    sys.exit(max(p.wait() for p in ps))
