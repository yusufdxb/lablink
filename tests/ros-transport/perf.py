#!/usr/bin/env python3
"""Performance of the transports under identical conditions: two containers,
one clock, the measuring program of `ros benchmark` started by this script on
both ends, so that LabLink is not even installed in the way of `native`.
Thresholds: THRESHOLDS.md, registered before the first run.

  perf.py --bin DIR --out FILE [--rmw cyclone|fast] [--runs 5] [--seconds 10] [--part latency|recovery|idle]
"""
import argparse, json, os, random, re, statistics as st, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run as T  # noqa: E402

BENCH = HERE.parent.parent / "crates/lablink-ros/src/py/bench.py"
WAYS = ["native", "dds", "direct", "auto", "relay"]
LOADS = {"small": dict(size=1000, hz=100, stream_size=1, stream_hz=0),
         "sensors": dict(size=1000, hz=100, stream_size=500_000, stream_hz=15)}
ENV = "~/.local/state/lablink/ros/lab+robot/env.sh"


def connect(w, way, link=None):
    if way == "native":
        # Nothing of LabLink's beside the baseline: no relay, no monitoring.
        if w.ros("status")["connections"]:
            w.ros("disconnect", "robot")
        for c in (w.ws, w.rb):
            for _ in range(100):
                if not w.on(c, "pgrep -f '^python3 -c .*_lablink_'", check=False).stdout.strip():
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("something of LabLink's still runs")
        time.sleep(2)
        return 0.0, None
    # A topic named for the relay limits commands, and DDS is refused then.
    if w.ros("status")["connections"]:
        w.ros("disconnect", "robot")
    t = time.time(); a = ["--allow", "relay", "--send", "/cmd"] if way == "relay" else []
    v = w.ros("connect", "robot", "--mode", way, *a)
    e = v["transport"]["effective"]; want = {"dds": ("managed-dds",), "auto": ("managed-dds", "native-dds", "direct")}.get(way, (way,))
    assert e in want, (way, e, v["summary"])
    return time.time() - t, v


def setup(w, way, rmw):
    return f". /opt/ros/{w.ws_distro}/setup.bash; export ROS_DOMAIN_ID={w.domain} RMW_IMPLEMENTATION={rmw}" if way == "native" else f". {ENV}"


def bench(w, way, rmw, load, seconds):
    hx = "%016x" % random.getrandbits(64), "%016x" % random.getrandbits(64)
    cfg = lambda side: json.dumps(dict(LOADS[load], side=side, hex=hx[0], hex2=hx[1], seconds=seconds, interface="eth0", raw=False))
    out = {}

    def end(side, c, env):
        r = w.on(c, f"{env}; python3 /tmp/bench.py '{cfg(side)}'", check=False, timeout=seconds + 90)
        l = [x for x in r.stdout.splitlines() if x.startswith("@@probe ")]
        out[side] = json.loads(l[-1][8:]) if l else {"error": (r.stdout + r.stderr)[-300:]}
    robot = f". /opt/ros/{w.robot_distro}/setup.bash; export ROS_DOMAIN_ID={w.domain} RMW_IMPLEMENTATION={rmw}"
    ts = [threading.Thread(target=end, args=a) for a in (("robot", w.rb, robot), ("here", w.ws, setup(w, way, rmw)))]
    [t.start() for t in ts]; [t.join() for t in ts]
    return out


def others():
    """Cores that programs outside the llcamp and lltr containers use, over one second."""
    def used():
        busy = [int(x) for x in open("/proc/stat").readline().split()[1:]]; mine = 0
        for d in OWN:
            try:
                mine += int(re.search(r"usage_usec (\d+)", (d / "cpu.stat").read_text())[1])
            except (OSError, TypeError):
                pass
        return (sum(busy) - busy[3] - busy[4]) / HZ, mine / 1e6
    a = used(); time.sleep(1); b = used(); return round(b[0] - a[0] - (b[1] - a[1]), 2)


OWN, HZ = [], os.sysconf("SC_CLK_TCK")


def quiet(f):
    """`f()` while nothing else loads this computer. Disturbed runs are kept
    apart and repeated, whatever they measured and whichever way it was."""
    for n in range(12):
        t = time.time()
        while others() > 1.5:
            if time.time() - t > 1800:
                raise RuntimeError("this computer is not quiet")
            time.sleep(5)
        seen, stop = [], threading.Event(); w = threading.Thread(target=lambda: [seen.append(others()) for _ in iter(stop.is_set, True)]); w.start(); r = f(); stop.set(); w.join()
        r["others_cores"] = max(seen)
        if sorted(seen)[len(seen) * 9 // 10] <= 2.0:
            return r
        DISTURBED.append(r); print("  disturbed, again:", seen, flush=True)
    raise RuntimeError("disturbed 12 times")


DISTURBED = []


def world(name, idx, bins, rmw):
    w = T.World(name, idx, bins=bins); w.__enter__()
    w.node(T.D(w, rmw))
    # A user's terminal that is set up for something else: `dds` configures.
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", "export ROS_DOMAIN_ID=3")
    for c in (w.ws, w.rb):
        i = T.H.sh("docker", "inspect", "-f", "{{.Id}}", c).stdout.strip(); OWN.extend(Path("/sys/fs/cgroup").glob(f"**/docker-{i}.scope"))
        T.H.sh("docker", "cp", "-q", str(BENCH), f"{c}:/tmp/bench.py")
        w.on(c, "pkill -f lablink_probe_; pkill -f 'while :'", root=True, check=False)  # the watcher costs CPU
    return w


def latency(a, rmw):
    w, rows = world("perf", 190, a.bin, rmw), []
    try:
        for i in range(a.runs):
            for way in random.sample(WAYS, len(WAYS)):
                sec, _ = connect(w, way)
                for load in LOADS:
                    r = quiet(lambda: bench(w, way, rmw, load, a.seconds))
                    rows.append(dict(run=i, way=way, load=load, connect_s=round(sec, 1), rmw=rmw, **r)); h = r["here"]
                    print(i, way, load, h.get("error") or (h["round_trip_us"], h["messages"]["lost"], (h.get("stream") or {}).get("throughput_bps")), flush=True)
                a.out.write_text(json.dumps(rows)); a.out.with_suffix(".disturbed.json").write_text(json.dumps(DISTURBED))
    finally:
        w.close()
    return rows


def recovery(a, rmw):
    """10 s without any path; from its return until the first message."""
    w, rows = world("rec", 191, a.bin, rmw), []
    lis = "import rclpy,time\nfrom rclpy.node import Node\nfrom std_msgs.msg import String\nrclpy.init()\nn=Node('l')\nn.create_subscription(String,'/chatter',lambda m:print(time.time(),flush=True),10)\nrclpy.spin(n)"
    try:
        w.on(w.ws, f"cat > /tmp/l.py <<'X'\n{lis}\nX")
        for i in range(3):
            for way in random.sample(WAYS, 4):
                connect(w, way)
                w.on(w.ws, f"{setup(w, way, rmw)}; exec python3 /tmp/l.py > /tmp/l.out 2>&1", detach=True); time.sleep(6)
                for c in (w.ws, w.rb):
                    w.on(c, "iptables -I INPUT ! -i lo -j DROP", root=True)
                time.sleep(10); t = time.time()
                for c in (w.ws, w.rb):
                    w.on(c, "iptables -F", root=True)
                time.sleep(45); got = [float(x) for x in w.on(w.ws, "grep -xE '[0-9.]+' /tmp/l.out; true").stdout.split()]
                back = [x - t for x in got if x > t]; rows.append(dict(run=i, way=way, rmw=rmw, back_s=round(back[0], 2) if back else None)); print(rows[-1], flush=True)
                w.on(w.ws, "pkill -9 -f '^python3 /tmp/l.py'; sleep 0.5; true", check=False); a.out.write_text(json.dumps(rows))
    finally:
        w.close()
    return rows


def idle(a, rmw):
    """What a connection costs while nobody uses it: CPU of the whole
    workstation container over 11 minutes, one full check included, against
    one without a connection."""
    ws = [world("idle0", 192, a.bin, rmw), world("idle1", 193, a.bin, rmw)]
    cpu = lambda c: int(T.H.sh("docker", "exec", c, "bash", "-c", "grep usage_usec /sys/fs/cgroup/cpu.stat").stdout.split()[1])
    try:
        connect(ws[1], "dds"); time.sleep(20)
        p3 = ws[1].on(ws[1].ws, "ss -uapn | grep -E 'lablink|python' ; pgrep -af 'lablink_(probe|relay)'", root=True, check=False).stdout
        rb = ws[1].on(ws[1].rb, "pgrep -af 'lablink'", root=True, check=False).stdout
        look = lambda: ws[1].on(ws[1].ws, "ss -uapn | grep -cE 'lablink|python'; pgrep -fc '^python3 -c .*_lablink_'", root=True, check=False).stdout.split() + ws[1].on(ws[1].rb, "pgrep -fc '^python3 -c .*_lablink_'", root=True, check=False).stdout.split()
        x = [cpu(w.ws) for w in ws]; t = time.time(); looks = []
        while time.time() - t < 660:
            looks.append(any(int(n) for n in look())); time.sleep(10)
        y = [cpu(w.ws) for w in ws]; dt = time.time() - t
        checks = len([h for h in ws[1].ros("history", "robot")["history"] if h["event"] == "monitor"])
        r = dict(rmw=rmw, seconds=dt, core_without=(y[0] - x[0]) / 1e6 / dt, core_with=(y[1] - x[1]) / 1e6 / dt, checks=checks, dds_sockets_or_probes=p3, on_robot=rb, looks=len(looks), looks_with_a_test=sum(looks))
        extra = r["core_with"] - r["core_without"]
        # One check takes under a minute of the eleven.
        r["P3"] = not p3.strip() and sum(looks) <= max(1, checks) * 6; r["P4"] = extra < .01 and checks >= 1 and r["P3"]
        a.out.write_text(json.dumps([r])); print(r, flush=True)
    finally:
        [w.close() for w in ws]


def judge(rows):
    """P1 and P2, from the medians over the runs."""
    ok = True
    for rmw in sorted({r["rmw"] for r in rows}):
        for load in LOADS:
            def med(way, f):
                v = [f(r["here"]) for r in rows if (r["rmw"], r["way"], r["load"]) == (rmw, way, load) and not r["here"].get("error")]
                return st.median(v) if v else None
            print(f"\n{rmw} {load}\n  {'':8}" + "".join(f"{k:>12}" for k in ("p50 us", "p95 us", "p99 us", "jitter us", "lost %", "stream lost%", "Mbit/s", "discovery ms")))
            base = {}
            for way in WAYS:
                mine = [r for r in rows if (r["rmw"], r["way"], r["load"]) == (rmw, way, load)]
                good = [r for r in mine if not r["here"].get("error") and not r["robot"].get("error")]
                if len(good) < 5 or len(good) < len(mine):
                    print(f"  {way:8} {len(good)} of {len(mine)} runs have a result, at least 5 and all are needed"); ok = False; continue
                q = [med(way, lambda h, k=k: h["round_trip_us"][k]) for k in ("p50", "p95", "p99")]
                # All runs together: a bad one does not disappear in a median.
                lost = 100 * sum(r["here"]["messages"]["lost"] for r in good) / sum(r["here"]["messages"]["sent"] for r in good)
                sent = sum(r["robot"]["stream_sent"] for r in good); gone = 100 * (1 - sum((r["here"].get("stream") or {}).get("arrived", 0) for r in good) / sent) if sent else 0
                twice = sum(r["here"]["messages"]["duplicates"] + (r["here"].get("stream") or {}).get("duplicates", 0) for r in good)
                mb = med(way, lambda h: (h.get("stream") or {}).get("throughput_bps", 0) / 1e6)
                print(f"  {way:8}" + "".join(f"{x:12.1f}" for x in (*q, med(way, lambda h: h["jitter_us"]), lost, gone, mb, med(way, lambda h: h["discovery_ms"]))))
                if twice:
                    print(f"           MISSED C8: {twice} duplicates"); ok = False
                if way == "native":
                    base = dict(q=q, lost=lost, gone=gone, mb=mb)
                elif way != "relay" and base:
                    lim = [max(b * (1 + p), b + u) for b, p, u in zip(base["q"], (.10, .15, .25), (50, 100, 250))]
                    miss = [k for k, x, l in zip(("P1 p50", "P1 p95", "P1 p99"), q, lim) if x > l]
                    miss += [k for k, bad in (("P2 lost", lost > base["lost"] + .1), ("P2 stream lost", gone > base["gone"] + .1), ("P2 throughput", mb < .95 * base["mb"])) if bad]
                    ok &= not miss; print(f"           {'MISSED ' + ', '.join(miss) if miss else 'within P1 and P2'}")
    return ok


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("--bin"); p.add_argument("--out", type=Path, required=True); p.add_argument("--rmw", default="cyclone", choices=["cyclone", "fast"])
    p.add_argument("--runs", type=int, default=5); p.add_argument("--seconds", type=int, default=10); p.add_argument("--part", default="latency"); p.add_argument("--judge", nargs="*")
    p.add_argument("--ways", help="only these, by commas")
    a = p.parse_args()
    if a.ways: WAYS[:] = a.ways.split(",")
    if a.judge:
        sys.exit(not judge([r for f in a.judge for r in json.loads(Path(f).read_text())]))
    rmw = T.CYC if a.rmw == "cyclone" else T.FAST
    r = dict(latency=latency, recovery=recovery, idle=idle)[a.part](a, rmw)
    if a.part == "latency":
        sys.exit(not judge(r))
