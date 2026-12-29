# LabLink ROS benchmark. One copy on each end, in the ROS environment that is
# measured, on topics of its own (/lablink_probe_<hex>_*). This computer sends
# numbered, stamped messages and the robot's end sends each one's times back;
# meanwhile the robot can send a stream of large ones. Discovery is measured
# apart, before the first counted message. One JSON line, prefixed "@@probe ".
import glob, json, os, resource, socket, sys, time

C = json.loads(sys.argv[1])
R = {"error": None}
NOW = time.time_ns
# In two parts: this program must not take itself for a relay.
RELAY = b"_lablink_" + b"relay_"


def lablinks():
    """CPU seconds and memory of LabLink's own programs on this machine."""
    out = {"cpu_s": 0.0, "rss_mb": 0.0, "programs": 0}
    for p in glob.glob("/proc/[0-9]*"):
        try:
            c = open(p + "/cmdline", "rb").read()
            if c.split(b"\0")[0].endswith(b"lablinkd") or (
                    c.startswith(b"python3") and RELAY in c):
                f = open(p + "/stat").read().rsplit(")", 1)[1].split()
                out["cpu_s"] += (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
                out["rss_mb"] += int(f[21]) * os.sysconf("SC_PAGE_SIZE") / 1e6
                out["programs"] += 1
        except (OSError, IndexError, ValueError):
            pass
    return out


def wire():
    try:
        d = "/sys/class/net/%s/statistics/" % C["interface"]
        return [int(open(d + k).read()) for k in ("rx_bytes", "tx_bytes")]
    except OSError:
        return None


def quantiles(v):
    v = sorted(v)
    at = lambda q: v[min(len(v) - 1, int(q * len(v)))]
    return {"n": len(v), "min": v[0], "p50": at(.5), "p95": at(.95), "p99": at(.99), "max": v[-1]} if v else None


def order(seqs):
    seen, high, late, twice = set(), 0, 0, 0
    for s in seqs:
        if s in seen:
            twice += 1
            continue
        seen.add(s)
        late += s < high
        high = max(high, s)
    return {"arrived": len(seen), "duplicates": twice, "reordered": late}


try:
    import rclpy
    from rclpy.executors import SingleThreadedExecutor
    from rclpy.node import Node
    from rclpy.qos import QoSProfile, ReliabilityPolicy
    from std_msgs.msg import String

    here = C["side"] == "here"
    rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
    n = Node("_lablink_probe_%s_%s" % (C["hex"], C["side"]), enable_rosout=False,
             start_parameter_services=False, use_global_arguments=False)
    ex = SingleThreadedExecutor()
    ex.add_node(n)
    q = lambda d: QoSProfile(depth=d, reliability=ReliabilityPolicy.RELIABLE)
    up, down = ("/lablink_probe_%s_%s" % (C["hex"], x) for x in ("to_robot", "to_here"))
    flood = "/lablink_probe_%s_to_here" % C["hex2"]
    sec, hz, t0 = float(C["seconds"]), float(C["hz"]), time.monotonic()
    pad = "x" * max(0, int(C["size"]) - 30)
    state = {"until": None}

    if here:
        rows, stream = [], []
        p = n.create_publisher(String, up, q(1000))

        def back(m):
            t = NOW()
            s, sent, there = m.data.split(" ")
            rows.append((int(s), int(sent), int(there), t))
        n.create_subscription(String, down, back, q(1000))

        def big(m):
            t = NOW()
            s, sent, _ = m.data.split(" ", 2)
            stream.append((int(s), int(sent), t, len(m.data)))
        if C["stream_hz"]:
            n.create_subscription(String, flood, big, q(5))
        while not (n.count_subscribers(up) and n.count_publishers(down)) and time.monotonic() - t0 < 25:
            ex.spin_once(timeout_sec=0.01)
        R["discovery_ms"] = round((time.monotonic() - t0) * 1e3, 1)
        while not rows and time.monotonic() - t0 < 30:
            p.publish(String(data="0 %d %s" % (NOW(), pad)))
            ex.spin_once(timeout_sec=0.05)
        if not rows:
            raise RuntimeError("no message came back within 30 s")
        R["first_message_ms"] = round((time.monotonic() - t0) * 1e3, 1)
        # Everything has settled before anything is counted.
        end = time.monotonic() + 1.0
        while time.monotonic() < end:
            ex.spin_once(timeout_sec=0.05)
        rows.clear()
        cpu, own, bytes0, sent, start = time.process_time(), lablinks(), wire(), 0, time.monotonic()
        while time.monotonic() - start < sec:
            sent += 1
            # The first counted message starts the robot's stream.
            p.publish(String(data="%d %d %s" % (sent, NOW(), pad)))
            due = start + sent / hz
            while due - time.monotonic() > 0:
                ex.spin_once(timeout_sec=max(0.0, due - time.monotonic()))
            ex.spin_once(timeout_sec=0)
        took, own1, bytes1 = time.monotonic() - start, lablinks(), wire()
        p.publish(String(data="-1 0 " + pad))
        R["cpu_cores"] = round((time.process_time() - cpu) / took, 4)
        R["lablink_cores"] = round((own1["cpu_s"] - own["cpu_s"]) / took, 4)
        R["lablink"] = own1
        if bytes0 and bytes1:
            R["wire_bps"] = {"in": int((bytes1[0] - bytes0[0]) * 8 / took), "out": int((bytes1[1] - bytes0[1]) * 8 / took)}
        end = time.monotonic() + 3
        while time.monotonic() < end:
            ex.spin_once(timeout_sec=0.05)
        rows = [r for r in rows if r[0] > 0]
        if not rows:
            raise RuntimeError("no counted message came back")
        rtt = [(b - a) / 1e3 for _, a, _, b in rows]
        # The clocks: the fastest round trip bounds how far they are apart.
        _, a, m, b = min(rows, key=lambda r: r[3] - r[1])
        offset, sure = (m - (a + b) / 2) / 1e3, (b - a) / 2e3
        way = [(m - a) / 1e3 - offset for _, a, m, _ in rows]
        R["round_trip_us"] = quantiles(rtt)
        R["to_robot_us"] = quantiles(way)
        R["clock_offset_us"], R["clock_uncertainty_us"] = round(offset, 1), round(sure, 1)
        R["jitter_us"] = round(sum(abs(x - y) for x, y in zip(rtt, rtt[1:])) / max(1, len(rtt) - 1), 1)
        R["messages"] = dict(sent=sent, size=len(pad) + 30, hz=round(sent / took, 1), **order([r[0] for r in rows]))
        R["messages"]["lost"] = sent - R["messages"]["arrived"]
        if C["stream_hz"]:
            s = [r for r in stream if r[0] > 0]
            o = order([r[0] for r in s])
            span = (s[-1][2] - s[0][2]) / 1e9 if len(s) > 1 else 0
            R["stream"] = dict(o, last=max([r[0] for r in s], default=0), throughput_bps=int(sum(r[3] for r in s[1:]) * 8 / span) if span else 0,
                               to_here_us=quantiles([(t - a) / 1e3 + offset for _, a, t, _ in s]))
        if C.get("raw"):
            R["raw"] = rows
    else:
        p = n.create_publisher(String, down, q(1000))
        f = n.create_publisher(String, flood, q(5)) if C["stream_hz"] else None
        filler = "x" * int(C["stream_size"])
        run = {"on": False, "n": 0, "t": 0.0}

        def echo(m):
            t = NOW()
            s, sent, _ = m.data.split(" ", 2)
            if s == "-1":
                run.update(on=False, end=True)
                return
            p.publish(String(data="%s %s %d" % (s, sent, t)))
            if f and s != "0" and not run["on"] and "end" not in run:
                run.update(on=True, t=time.monotonic())
        n.create_subscription(String, up, echo, q(1000))
        cpu, own, w0 = time.process_time(), lablinks(), time.monotonic()
        until, last = t0 + 40 + sec, None
        while time.monotonic() < until:
            if run["on"]:
                due = run["t"] + run["n"] / C["stream_hz"]
                if time.monotonic() >= due:
                    run["n"] += 1
                    f.publish(String(data="%d %d %s" % (run["n"], NOW(), filler)))
                ex.spin_once(timeout_sec=max(0.0, min(0.05, due - time.monotonic())))
            else:
                ex.spin_once(timeout_sec=0.05)
            if "end" in run:
                last = last or time.monotonic()
                if time.monotonic() - last > 1.5:
                    break
        took, own1 = time.monotonic() - w0, lablinks()
        R.update(stream_sent=run["n"], cpu_cores=round((time.process_time() - cpu) / took, 4), lablink=own1,
                 lablink_cores=round((own1["cpu_s"] - own["cpu_s"]) / took, 4))
    R["rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e3, 1)
except BaseException as e:
    R["error"] = (type(e).__name__ + ": " + str(e))[:400]
print("\n@@probe " + json.dumps(R), flush=True)
os._exit(0)
