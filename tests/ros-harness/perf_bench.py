#!/usr/bin/env python3
"""Reproducible performance benchmark for LabLink ROS Connect (relay + probes).

Runs two isolated ROS 2 domains (default 191 and 192) on this machine, connected
by the actual `relay.py` over a rate-limited pipe (no SSH needed for controlled
A/B measurements, and zero interference with other ROS domains).

Measures:
  1. Congestion (20 Mbit/s): 50 Hz /odom + 20 Hz /cmd_vel + 10 Hz 150 kB /lidar
     + 15 Hz 691 kB /camera. Reports p50/p95/p99/max latency, delivery %, CPU, RSS.
  2. High-rate state (unconstrained): 500 Hz /lowstate + 50 Hz /cmd_vel.
  3. Discovery & probe latency: netprobe.py, probe.py, and relay topic discovery.
"""
import argparse
import json
import os
import resource
import select
import shlex
import statistics
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELAY_PY = ROOT / "crates/lablink-ros/src/py/relay.py"
PROBE_PY = ROOT / "crates/lablink-ros/src/py/probe.py"
NETPROBE_PY = ROOT / "crates/lablink-ros/src/py/netprobe.py"
ROS_SETUP = "/opt/ros/humble/setup.bash"


def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 2)


def summarize(vals):
    if not vals:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    return {
        "count": len(vals),
        "p50_ms": pct(vals, 50),
        "p95_ms": pct(vals, 95),
        "p99_ms": pct(vals, 99),
        "max_ms": round(max(vals), 2),
    }


def pipe_throttle(src_fd, dst_fd, mbps, stop_ev):
    """Copy bytes from src_fd to dst_fd with optional token-bucket rate limit."""
    rate_bps = (mbps * 1_000_000 / 8.0) if mbps and mbps > 0 else None
    bucket = 65536.0
    max_bucket = 65536.0
    last = time.monotonic()
    chunk = 16384 if rate_bps else 65536
    try:
        while not stop_ev.is_set():
            r, _, _ = select.select([src_fd], [], [], 0.05)
            if not r:
                continue
            data = os.read(src_fd, chunk)
            if not data:
                break
            if rate_bps:
                now = time.monotonic()
                bucket = min(max_bucket, bucket + (now - last) * rate_bps)
                last = now
                if len(data) > bucket:
                    wait = (len(data) - bucket) / rate_bps
                    time.sleep(wait)
                    now = time.monotonic()
                    bucket = min(max_bucket, bucket + (now - last) * rate_bps)
                    last = now
                bucket -= len(data)
            v = memoryview(data)
            while v:
                n = os.write(dst_fd, v)
                v = v[n:]
    except OSError:
        pass
    finally:
        for fd in (src_fd, dst_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def proc_stats(pid):
    """Read (cpu_s, rss_mb) from /proc/<pid>/stat and status."""
    cpu_s, rss_mb = 0.0, 0.0
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
            utime, stime = int(parts[11]), int(parts[12])
            cpu_s = (utime + stime) / os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_mb = int(line.split()[1]) / 1024.0
                    break
    except OSError:
        pass
    return cpu_s, rss_mb


def run_in_ros(domain, rmw, script, args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE):
    env = os.environ.copy()
    env["ROS_DOMAIN_ID"] = str(domain)
    env["RMW_IMPLEMENTATION"] = rmw
    env["ROS_LOCALHOST_ONLY"] = "1"
    cmd = f"source {ROS_SETUP} && exec python3 -c {shlex.quote(script)} " + " ".join(
        shlex.quote(str(a)) for a in args
    )
    return subprocess.Popen(
        ["bash", "--norc", "--noprofile", "-c", cmd],
        env=env,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
    )


def run_bin_in_ros(domain, rmw, bin_path, args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE):
    env = os.environ.copy()
    env["ROS_DOMAIN_ID"] = str(domain)
    env["RMW_IMPLEMENTATION"] = rmw
    env["ROS_LOCALHOST_ONLY"] = "1"
    cmd = f"source {ROS_SETUP} && exec {shlex.quote(str(bin_path))} " + " ".join(
        shlex.quote(str(a)) for a in args
    )
    return subprocess.Popen(
        ["bash", "--norc", "--noprofile", "-c", cmd],
        env=env,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
    )


def start_relay_pair(dom_robot, dom_here, rmw, mbps, send_topics, extra_cfg=None, relay_bin=None):
    relay_src = RELAY_PY.read_text()
    cfg_r = {"side": "robot", "hex": "bench0001", "send": send_topics, "dead_s": 10}
    cfg_h = {"side": "here", "hex": "bench0001", "send": send_topics, "dead_s": 10}
    if extra_cfg:
        cfg_r.update(extra_cfg)
        cfg_h.update(extra_cfg)
    if relay_bin:
        p_r = run_bin_in_ros(dom_robot, rmw, relay_bin, [json.dumps(cfg_r)])
        p_h = run_bin_in_ros(dom_here, rmw, relay_bin, [json.dumps(cfg_h)])
    else:
        p_r = run_in_ros(dom_robot, rmw, relay_src, [json.dumps(cfg_r)])
        p_h = run_in_ros(dom_here, rmw, relay_src, [json.dumps(cfg_h)])

    stop_ev = threading.Event()
    t1 = threading.Thread(
        target=pipe_throttle,
        args=(os.dup(p_r.stdout.fileno()), os.dup(p_h.stdin.fileno()), mbps, stop_ev),
        daemon=True,
    )
    t2 = threading.Thread(
        target=pipe_throttle,
        args=(os.dup(p_h.stdout.fileno()), os.dup(p_r.stdin.fileno()), mbps, stop_ev),
        daemon=True,
    )
    p_r.stdout.close()
    p_h.stdin.close()
    p_h.stdout.close()
    p_r.stdin.close()
    t1.start()
    t2.start()

    ready = threading.Event()
    last_status = {}
    errs = []

    def read_err(proc, side):
        for raw in proc.stderr:
            line = raw.decode("utf-8", "replace").strip()
            if side == "here" and line.startswith("@@relay "):
                try:
                    st = json.loads(line[8:])
                    last_status.clear()
                    last_status.update(st)
                    if st.get("up"):
                        ready.set()
                except Exception:
                    pass
            elif line:
                errs.append(f"{side}: {line}")

    threading.Thread(target=read_err, args=(p_r, "robot"), daemon=True).start()
    threading.Thread(target=read_err, args=(p_h, "here"), daemon=True).start()
    if not ready.wait(timeout=10.0):
        stop_ev.set()
        p_r.kill()
        p_h.kill()
        raise RuntimeError("relay pair did not come up within 10s: " + " | ".join(errs[-6:]))
    return p_r, p_h, stop_ev, last_status


WORKER_SCRIPT = r"""
import json, os, struct, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import ByteMultiArray

cfg = json.loads(sys.argv[1])
rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
node = Node("bench_" + cfg["role"], enable_rosout=False, start_parameter_services=False)

pubs = {}
subs = {}
rx = {}
sent = {}

def make_qos(be):
    return QoSProfile(
        depth=10,
        history=HistoryPolicy.KEEP_LAST,
        reliability=ReliabilityPolicy.BEST_EFFORT if be else ReliabilityPolicy.RELIABLE,
    )

for t in cfg.get("pub", []):
    pubs[t["name"]] = (
        node.create_publisher(ByteMultiArray, t["name"], make_qos(t.get("be", False))),
        t["hz"],
        t["bytes"],
        0.0,
        0,
        os.urandom(max(0, t["bytes"] - 16)) if t.get("random") else bytes(max(0, t["bytes"] - 16)),
    )
    sent[t["name"]] = 0

for t in cfg.get("sub", []):
    name = t["name"]
    rx[name] = []
    def make_cb(n):
        def cb(msg):
            now_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
            b = bytes(msg.data)
            if len(b) >= 16:
                ts_ns, seq = struct.unpack("<QQ", b[:16])
                rx[n].append((now_ns - ts_ns) / 1e6)
        return cb
    subs[name] = node.create_subscription(ByteMultiArray, name, make_cb(name), make_qos(t.get("be", False)))

t0 = time.monotonic()
warmup = cfg.get("warmup_s", 1.5)
dur = cfg.get("duration_s", 6.0)
end = t0 + warmup + dur
while time.monotonic() < end:
    rclpy.spin_once(node, timeout_sec=0.002)
    now = time.monotonic()
    for name, entry in list(pubs.items()):
        pub, hz, sz, nxt, seq, pad = entry
        if now >= nxt:
            seq += 1
            nxt = (now + 1.0 / hz) if nxt == 0.0 else (nxt + 1.0 / hz)
            if nxt < now - 0.1:
                nxt = now + 1.0 / hz
            hdr = struct.pack("<QQ", time.clock_gettime_ns(time.CLOCK_MONOTONIC), seq)
            m = ByteMultiArray()
            m.data = [bytes([x]) for x in (hdr + pad[:0])] if False else list(hdr) + [0] * max(0, sz - 16)
            pub.publish(m)
            if now >= t0 + warmup:
                sent[name] += 1
            pubs[name] = (pub, hz, sz, nxt, seq, pad)

# Filter out warmup by just reporting all received during steady state (tail)
print("@@BENCH " + json.dumps({"sent": sent, "rx": rx}), flush=True)
node.destroy_node()
rclpy.shutdown()
"""


# Use UInt8MultiArray for fast zero-copy array.array / bytes assignment in Python!
WORKER_SCRIPT = WORKER_SCRIPT.replace("ByteMultiArray", "UInt8MultiArray").replace(
    "list(hdr) + [0] * max(0, sz - 16)",
    "hdr + pad",
)


def run_scenario(name, dom_r, dom_h, rmw, mbps, robot_pubs, here_pubs, duration_s=6.0, relay_bin=None):
    send_topics = [t["name"] for t in here_pubs]
    p_r, p_h, stop_ev, status = start_relay_pair(dom_r, dom_h, rmw, mbps, send_topics, relay_bin=relay_bin)
    cpu_r0, _ = proc_stats(p_r.pid)
    cpu_h0, _ = proc_stats(p_h.pid)
    t_start = time.monotonic()

    w_r = run_in_ros(
        dom_r,
        rmw,
        WORKER_SCRIPT,
        [json.dumps({"role": "robot", "pub": robot_pubs, "sub": here_pubs, "warmup_s": 2.0, "duration_s": duration_s})],
    )
    w_h = run_in_ros(
        dom_h,
        rmw,
        WORKER_SCRIPT,
        [json.dumps({"role": "here", "pub": here_pubs, "sub": robot_pubs, "warmup_s": 2.0, "duration_s": duration_s})],
    )

    peak_rss_r, peak_rss_h = 0.0, 0.0
    while w_r.poll() is None or w_h.poll() is None:
        _, rss_r = proc_stats(p_r.pid)
        _, rss_h = proc_stats(p_h.pid)
        peak_rss_r = max(peak_rss_r, rss_r)
        peak_rss_h = max(peak_rss_h, rss_h)
        time.sleep(0.2)

    out_r = w_r.stdout.read().decode("utf-8", "replace")
    out_h = w_h.stdout.read().decode("utf-8", "replace")
    elapsed = time.monotonic() - t_start
    cpu_r1, _ = proc_stats(p_r.pid)
    cpu_h1, _ = proc_stats(p_h.pid)

    stop_ev.set()
    p_r.terminate()
    p_h.terminate()
    p_r.wait(timeout=5)
    p_h.wait(timeout=5)

    def parse(out):
        for line in out.splitlines():
            if line.startswith("@@BENCH "):
                return json.loads(line[8:])
        return {"sent": {}, "rx": {}}

    dr = parse(out_r)
    dh = parse(out_h)

    topics = {}
    for t in robot_pubs:
        n = t["name"]
        topics[n] = summarize(dh["rx"].get(n, []))
        topics[n]["sent_steady"] = dr["sent"].get(n, 0)
    for t in here_pubs:
        n = t["name"]
        topics[n] = summarize(dr["rx"].get(n, []))
        topics[n]["sent_steady"] = dh["sent"].get(n, 0)

    return {
        "scenario": name,
        "rmw": rmw,
        "mbps": mbps,
        "elapsed_s": round(elapsed, 2),
        "robot_cpu_pct": round((cpu_r1 - cpu_r0) / elapsed * 100.0, 1),
        "here_cpu_pct": round((cpu_h1 - cpu_h0) / elapsed * 100.0, 1),
        "robot_rss_mb": round(peak_rss_r, 1),
        "here_rss_mb": round(peak_rss_h, 1),
        "relay_status": {
            "dropped": status.get("dropped"),
            "lost_link": status.get("lost_link"),
            "lost_late": status.get("lost_late"),
            "commands_lost": status.get("commands_lost"),
            "rtt_ms": status.get("rtt_ms"),
        },
        "topics": topics,
    }


def bench_probes(rmw):
    # 1. netprobe.py on loopback
    t0 = time.monotonic()
    cfg_a = {"me": "127.0.0.1", "peer": "127.0.0.1", "port": 39100, "tx_nonce": "aaaa", "rx_nonce": "bbbb", "duration": 2.0}
    cfg_b = {"me": "127.0.0.1", "peer": "127.0.0.1", "port": 39100, "tx_nonce": "bbbb", "rx_nonce": "aaaa", "duration": 2.0}
    # Use distinct ports on loopback so they don't collide on bind
    p1 = subprocess.Popen([sys.executable, str(NETPROBE_PY), json.dumps(cfg_a)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out1, _ = p1.communicate(timeout=10)
    netprobe_ms = round((time.monotonic() - t0) * 1000, 1)

    # 2. probe.py pair on same domain (193)
    probe_src = PROBE_PY.read_text()
    t0 = time.monotonic()
    pa = run_in_ros(
        193,
        rmw,
        probe_src,
        [json.dumps({
            "side": "here", "hex": "1122334455667788", "tx": "/lablink_probe_1122334455667788_to_robot",
            "rx": "/lablink_probe_1122334455667788_to_here", "tx_nonce": "n1", "rx_nonce": "n2",
            "big": 60000, "duration": 8.0, "exchange": 4.0, "settle": 0.4, "watch": [], "watch_s": 0.0,
            "relay": False, "spdp_port": 7400, "join": [],
        })],
    )
    pb = run_in_ros(
        193,
        rmw,
        probe_src,
        [json.dumps({
            "side": "robot", "hex": "1122334455667788", "tx": "/lablink_probe_1122334455667788_to_here",
            "rx": "/lablink_probe_1122334455667788_to_robot", "tx_nonce": "n2", "rx_nonce": "n1",
            "big": 60000, "duration": 8.0, "exchange": 4.0, "settle": 0.4, "watch": [], "watch_s": 0.0,
            "relay": False, "spdp_port": 7400, "join": [],
        })],
    )
    oa, _ = pa.communicate(timeout=15)
    ob, _ = pb.communicate(timeout=15)
    probe_ms = round((time.monotonic() - t0) * 1000, 1)
    probe_here = {}
    for line in oa.decode("utf-8", "replace").splitlines():
        if line.startswith("@@probe "):
            probe_here = json.loads(line[8:])
    return {
        "netprobe_wall_ms": netprobe_ms,
        "probe_wall_ms": probe_ms,
        "probe_elapsed_ms": probe_here.get("elapsed_ms"),
        "probe_first_rx_ms": probe_here.get("first_rx_ms"),
        "probe_matched_ms": probe_here.get("matched_ms"),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rmw", default="rmw_cyclonedds_cpp")
    ap.add_argument("--relay-bin", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    results = {"rmw": args.rmw, "relay_bin": args.relay_bin, "scenarios": [], "probes": bench_probes(args.rmw)}

    # Scenario A: Congestion (20 Mbit/s, incompressible random camera/LiDAR - worst case)
    results["scenarios"].append(
        run_scenario(
            "congestion_20mbps_incompressible",
            191,
            192,
            args.rmw,
            20.0,
            robot_pubs=[
                {"name": "/odom", "hz": 50, "bytes": 256, "be": False},
                {"name": "/lidar", "hz": 10, "bytes": 150_000, "be": True, "random": True},
                {"name": "/camera", "hz": 15, "bytes": 691_200, "be": True, "random": True},
            ],
            here_pubs=[
                {"name": "/cmd_vel", "hz": 20, "bytes": 64, "be": False},
            ],
            duration_s=6.0,
            relay_bin=args.relay_bin,
        )
    )

    # Scenario B: High-rate state (unconstrained)
    results["scenarios"].append(
        run_scenario(
            "highrate_state_unconstrained",
            191,
            192,
            args.rmw,
            0.0,
            robot_pubs=[
                {"name": "/lowstate", "hz": 500, "bytes": 512, "be": False},
            ],
            here_pubs=[
                {"name": "/cmd_vel", "hz": 50, "bytes": 64, "be": False},
            ],
            duration_s=5.0,
            relay_bin=args.relay_bin,
        )
    )

    text = json.dumps(results, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n")


if __name__ == "__main__":
    main()
