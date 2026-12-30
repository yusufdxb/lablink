# LabLink ROS delivery probe. Runs on each end at the same time, inside the
# ROS environment under test, and exchanges messages on two topics of its
# own (/lablink_probe_<hex>_*). It never publishes on, calls or changes
# anything else. One JSON line on stdout, prefixed with "@@probe ".
import json, os, socket, struct, subprocess, sys, time

C = json.loads(sys.argv[1])
R = {"stage": "import", "small_rx": 0, "big_rx": 0, "peer_got_small": False,
     "peer_got_big": False, "matched_ms": None, "first_rx_ms": None, "nodes": [], "topics": [],
     "watched": [], "error": None, "self_rx": None, "saw_pub": False,
     "saw_sub": False, "rtt_us": None, "announced": [], "live": []}

LOCAL = """
import sys, time, rclpy
from rclpy.node import Node
from std_msgs.msg import String
rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
n = Node("_lablink_probe_local", enable_rosout=False, start_parameter_services=False, use_global_arguments=False)
p = n.create_publisher(String, sys.argv[1], 10)
t = time.monotonic()
while time.monotonic() - t < 7:
    p.publish(String(data="x"))
    rclpy.spin_once(n, timeout_sec=0.1)
"""

# What DDS participants announce about themselves: the discovery multicast of
# the domain, only listened to. It shows where a program wants to be reached,
# and whether announcements arrive at all, which ROS does not tell.
heard = {}


def listen():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("239.255.0.1", int(C["spdp_port"])))
    for ip in C.get("join", [])[:16]:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack(
                "4s4s", socket.inet_aton("239.255.0.1"), socket.inet_aton(ip)))
        except OSError:
            pass
    s.setblocking(False)
    return s


def announcement(d, src):
    if d[:4] != b"RTPS" or len(d) < 24:
        return
    who, o = d[8:20], 20
    while o + 4 <= len(d):
        e = "<" if d[o + 1] & 1 else ">"
        n = struct.unpack(e + "H", d[o + 2:o + 4])[0]
        b = d[o + 4:o + 4 + n] if n else d[o + 4:]
        if d[o] == 0x15 and b[8:12] == b"\x00\x01\x00\xc2":
            p = 4 + struct.unpack(e + "H", b[2:4])[0]
            params(b, p, e, d[o + 1], who, src, d[6:8])
        o += 4 + len(b)


def params(b, p, e, flags, who, src, vendor):
    def walk(p, e, take):
        while p + 4 <= len(b):
            k, n = struct.unpack(e + "HH", b[p:p + 4])
            if k == 1:
                return p + 4
            take(k, b[p + 4:p + 4 + n])
            p += 4 + n
        return p

    if flags & 2:
        p = walk(p, e, lambda k, v: None)
    e = "<" if b[p + 1:p + 2] == b"\x03" else ">"
    at = []

    def take(k, v):
        if k in (0x31, 0x32) and len(v) >= 24:
            kind, port = struct.unpack(e + "iI", v[:8])
            if kind == 1 and len(at) < 16:
                at.append("%d.%d.%d.%d" % tuple(v[20:24]))

    walk(p + 4, e, take)
    if len(heard) < 100:
        heard[who] = {"from": src, "vendor": {b"\x01\x0f": "fastdds", b"\x01\x10": "cyclonedds"}.get(
            vendor, "other"), "addresses": sorted(set(at))}


def hear():
    for _ in range(50):
        try:
            d, a = ears.recvfrom(65535)
        except OSError:
            return
        try:
            announcement(d, a[0])
        except Exception:
            pass


def done():
    print("\n@@probe " + json.dumps(R), flush=True)


def qos_view(q):
    f = lambda v: getattr(v, "name", str(v)).split(".")[-1]
    return {"reliability": f(q.reliability), "durability": f(q.durability)}


try:
    import rclpy
    from rclpy.executors import SingleThreadedExecutor
    from rclpy.node import Node
    from rclpy.qos import (DurabilityPolicy, HistoryPolicy, QoSProfile,
                           ReliabilityPolicy)
    from std_msgs.msg import String

    try:
        ears = None if C["relay"] else listen()
    except OSError:
        ears = None
    R["stage"] = "init"
    R["rmw"] = rclpy.get_rmw_implementation_identifier()
    if C["side"] == "here" and "cyclonedds" in R["rmw"]:
        # Only this end knows the other's address. Cyclone DDS announces
        # itself when it starts and then every 8 s: the first one is lost
        # when the other end is not up yet. Repeat it, in this test only.
        u = os.environ.get("CYCLONEDDS_URI", "").strip().rstrip(",")
        os.environ["CYCLONEDDS_URI"] = (u + "," if u else "") + (
            "<CycloneDDS><Domain><Discovery><SPDPInterval>500ms</SPDPInterval>"
            "</Discovery></Domain></CycloneDDS>")
    # No argv: nothing in the command line may remap the probe.
    # No log file: the probe leaves nothing on disk.
    rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
    # Hidden, and without the parameter services and /rosout publisher a
    # normal node adds to the graph.
    node = Node("_lablink_probe_" + C["hex"] + "_" + C["side"],
                enable_rosout=False, start_parameter_services=False,
                use_global_arguments=False)
    ex = SingleThreadedExecutor()
    ex.add_node(node)
    q = QoSProfile(depth=10, history=HistoryPolicy.KEEP_LAST,
                   reliability=ReliabilityPolicy.RELIABLE,
                   durability=DurabilityPolicy.VOLATILE)
    pub = node.create_publisher(String, C["tx"], q)
    t0 = time.monotonic()
    filler = "x" * int(C["big"])
    last = [0, 0]   # the peer's clock in its last message, and when that came
    rtts = []

    def on_msg(m):
        now = time.monotonic_ns()
        p = m.data.split(":", 7)
        # Only the peer's nonce counts: nothing else can fake a delivery.
        if len(p) != 8 or p[0] != C["rx_nonce"]:
            return
        if p[1] == "s":
            R["small_rx"] += 1
            last[:] = int(p[4]), now
            # Our own clock comes back, with how long the peer kept it: a
            # round trip that needs no common time.
            if int(p[5]) and len(rtts) < 200:
                rtts.append(now - int(p[5]) - int(p[6]))
        elif p[1] == "b" and len(p[7]) == int(C["big"]):
            R["big_rx"] += 1
        else:
            return
        R["peer_got_small"] |= p[2] == "1"
        R["peer_got_big"] |= p[3] == "1"
        if R["first_rx_ms"] is None:
            R["first_rx_ms"] = int((time.monotonic() - t0) * 1000)

    sub = node.create_subscription(String, C["rx"], on_msg, q)
    R["stage"] = "exchange"

    def send(kind):
        m = String()
        now = time.monotonic_ns()
        m.data = ":".join([C["tx_nonce"], kind, "1" if R["small_rx"] else "0",
                           "1" if R["big_rx"] else "0", str(now), str(last[0]),
                           str(now - last[1]),
                           filler if kind == "b" else ""])
        pub.publish(m)

    end = t0 + float(C["duration"])
    n = 0
    next_tx = t0
    settle = None
    while time.monotonic() < end:
        ex.spin_once(timeout_sec=0.05)
        now = time.monotonic()
        if ears:
            hear()
        R["saw_sub"] = R["saw_sub"] or node.count_subscribers(C["tx"]) > 0
        R["saw_pub"] = R["saw_pub"] or node.count_publishers(C["rx"]) > 0
        # Finding each other and passing messages are two things. Whoever
        # found the other gets the full time for messages from then on.
        if R["matched_ms"] is None and (R["small_rx"] or (R["saw_sub"] and R["saw_pub"])):
            R["matched_ms"] = int((now - t0) * 1000)
            end = max(end, now + float(C["exchange"]))
        if now >= next_tx:
            n += 1
            next_tx = now + (0.05 if n <= 6 else 0.2)
            send("s")
            if n == 1 or n % 5 == 0:
                send("b")
        ok = (R["small_rx"] and R["big_rx"] and R["peer_got_small"]
              and R["peer_got_big"])
        if ok and settle is None:
            # Keep answering a little longer: the peer needs our last
            # acknowledgement, and the graph needs time to fill.
            settle = now + float(C["settle"])
        if settle is not None and now >= settle:
            break
    R["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    if not R["small_rx"] and not C["relay"]:
        # Does ROS work on this machine alone? Asked of another process: within
        # one, messages do not pass through DDS's transports at all.
        R["stage"] = "local"
        t = C["tx"] + "_self"
        R["self_rx"] = 0
        node.create_subscription(String, t, lambda m: R.__setitem__("self_rx", R["self_rx"] + 1), q)
        other = subprocess.Popen([sys.executable, "-c", LOCAL, t], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.monotonic() + 6
        while time.monotonic() < end and not R["self_rx"]:
            ex.spin_once(timeout_sec=0.05)
        # Asked first: Fast DDS then removes its files in /dev/shm. But where the
        # network is broken a DDS program can hang when it is asked to end.
        other.terminate()
        try:
            other.wait(3)
        except subprocess.TimeoutExpired:
            other.send_signal(9)
            other.wait()
    if rtts:
        R["rtt_us"] = max(0, sorted(rtts)[len(rtts) // 2]) // 1000
    R["announced"] = list(heard.values())

    # Topics the user asked for: count real messages, using the QoS their
    # publishers offer. Listening only.
    R["stage"] = "watch"
    subs = []
    for name in C.get("watch", [])[:5]:
        w = {"topic": name, "type": None, "received": 0, "publishers": 0,
             "error": None}
        R["watched"].append(w)
        try:
            infos = node.get_publishers_info_by_topic(name)
            w["publishers"] = len(infos)
            if not infos:
                w["error"] = "no-publisher"
                continue
            w["type"] = infos[0].topic_type
            from rosidl_runtime_py.utilities import get_message
            try:
                T = get_message(w["type"])
            except Exception as e:
                w["error"] = "missing-type"
                w["detail"] = str(e)[:200]
                continue
            be = any(qos_view(i.qos_profile)["reliability"] == "BEST_EFFORT"
                     for i in infos)
            tl = all(qos_view(i.qos_profile)["durability"] == "TRANSIENT_LOCAL"
                     for i in infos)
            wq = QoSProfile(
                depth=5, history=HistoryPolicy.KEEP_LAST,
                reliability=ReliabilityPolicy.BEST_EFFORT if be
                else ReliabilityPolicy.RELIABLE,
                durability=DurabilityPolicy.TRANSIENT_LOCAL if tl
                else DurabilityPolicy.VOLATILE)

            def cb(_m, w=w):
                w["received"] += 1
            subs.append(node.create_subscription(T, name, cb, wq))
        except Exception as e:
            w["error"] = "failed"
            w["detail"] = str(e)[:200]
    if subs:
        end = time.monotonic() + float(C["watch_s"])
        while time.monotonic() < end and not all(
                w["received"] or w["error"] for w in R["watched"]):
            ex.spin_once(timeout_sec=0.1)

    # The robot's own data. Test messages show that the way is open; only this
    # shows that there is something on it. Both ends listen to the same few
    # topics, small ones first, and stop at the first message.
    R["stage"] = "live"
    BIG = ("Image", "PointCloud", "Grid", "Map", "Mesh", "Marker", "Depth", "Tensor")
    FIRST = ("Clock", "LaserScan", "Imu", "Odometry", "JointState", "TFMessage", "BatteryState", "String")

    # Whose publisher is it? Fast DDS writes the machine into its id. Others do
    # not, and what is not known is not claimed.
    def gid(i):
        return bytes(i.endpoint_gid[:16])

    fast = "fastrtps" in R["rmw"]
    machines = {gid(i)[:4] for i in node.get_publishers_info_by_topic(C["tx"])}

    def local(i):
        """It is known to be published on this computer."""
        return fast and gid(i)[:4] in machines

    def mine(i):
        return C["side"] == "here" and not C["relay"] and local(i)

    def listenable():
        out = []
        for name, types in node.get_topic_names_and_types():
            t = types[0] if len(types) == 1 else ""
            if (name.startswith("/lablink_probe_") or "/_" in name or not t
                    or name in ("/rosout", "/parameter_events") or name in C.get("send", [])):
                continue
            infos = [i for i in node.get_publishers_info_by_topic(name) if not i.node_name.startswith("_lablink_probe_") and not mine(i)]
            if infos:
                short = t.split("/")[-1]
                rank = FIRST.index(short) if short in FIRST else 50 + 50 * any(b in short for b in BIG)
                out.append((rank, name, t, infos))
        return sorted(out, key=lambda x: x[:2])

    if R["small_rx"]:
        from rosidl_runtime_py.utilities import get_message
        who = {}
        ears2, end = {}, time.monotonic() + float(C["live_s"])
        looked = 0.0
        while time.monotonic() < end and not any(w["received"] for w in R["live"]):
            # Offers of a relay and the graph come a little later.
            if len(ears2) < 4 and time.monotonic() - looked > 0.25:
                looked = time.monotonic()
                for _, name, t, infos in listenable()[:4]:
                    if name in ears2 or len(ears2) >= 4:
                        continue
                    w = {"topic": name, "type": t, "received": 0, "publishers": len(infos), "error": None}
                    who[name] = infos
                    ears2[name] = None
                    R["live"].append(w)
                    try:
                        be = any(qos_view(i.qos_profile)["reliability"] == "BEST_EFFORT" for i in infos)
                        tl = all(qos_view(i.qos_profile)["durability"] == "TRANSIENT_LOCAL" for i in infos)
                        ears2[name] = node.create_subscription(
                            get_message(t), name, lambda _m, w=w: w.__setitem__("received", w["received"] + 1),
                            QoSProfile(depth=5, history=HistoryPolicy.KEEP_LAST,
                                       reliability=ReliabilityPolicy.BEST_EFFORT if be else ReliabilityPolicy.RELIABLE,
                                       durability=DurabilityPolicy.TRANSIENT_LOCAL if tl else DurabilityPolicy.VOLATILE), raw=True)
                    except Exception as e:
                        w["error"] = "missing-type"
                        w["detail"] = str(e)[:200]
            ex.spin_once(timeout_sec=0.05)
        # One message may have come before the other end listened; that a topic
        # goes on speaking takes a second one.
        while C["side"] == "robot" and time.monotonic() < end and not any(w["received"] > 1 for w in R["live"]):
            ex.spin_once(timeout_sec=0.05)

        for w in R["live"]:
            now = [i for i in node.get_publishers_info_by_topic(w["topic"]) if not i.node_name.startswith("_lablink_probe_")]
            w["gids"] = sorted({gid(i).hex() for i in who[w["topic"]] + now})[:50]
            w["own"] = sorted({gid(i).hex() for i in who[w["topic"]] + now if local(i)})[:50]

    R["stage"] = "graph"
    try:
        R["nodes"] = sorted({(ns.rstrip("/") + "/" + nm) for nm, ns in
                             node.get_node_names_and_namespaces()})[:300]
    except Exception as e:
        R["graph_error"] = str(e)[:300]
    try:
        for name, types in node.get_topic_names_and_types()[:300]:
            if name.startswith("/lablink_probe_"):
                continue
            t = {"name": name, "types": types[:4], "pubs": [], "subs": []}
            for key, get in (("pubs", node.get_publishers_info_by_topic),
                             ("subs", node.get_subscriptions_info_by_topic)):
                for i in get(name)[:16]:
                    v = qos_view(i.qos_profile)
                    v["node"] = (i.node_namespace.rstrip("/") + "/" + i.node_name)
                    v["type"] = i.topic_type
                    t[key].append(v)
            R["topics"].append(t)
    except Exception as e:
        R["graph_error"] = str(e)[:300]
    R["stage"] = "done"
except BaseException as e:
    R["error"] = (type(e).__name__ + ": " + str(e))[:600]
done()
try:
    node.destroy_node()
    rclpy.shutdown()
except BaseException:
    pass
