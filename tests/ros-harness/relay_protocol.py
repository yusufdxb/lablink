#!/usr/bin/env python3
"""The relay's local end (py/relay.py) against a hostile or broken robot, in
a container without a network. Real rclpy; the robot's end is this script.

  tests/ros-harness/relay_protocol.py            # starts itself in Docker
"""
import collections
import json
import os
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAGIC = b"\n@@LLRELAY1\n"
HELLO, OFFER, GONE, WANT, UNWANT, DATA, PING, PONG, MISSING, ACK, LOAD = range(1, 12)
clock = lambda: time.clock_gettime(time.CLOCK_BOOTTIME)
NEXT = collections.Counter()


def head(i, late=0, n=None):
    """`n`: its number; the next one of the topic by default."""
    NEXT[i] = n or NEXT[i] + 1; return struct.pack("<IdQ", i, clock() - late, NEXT[i])


RELAY = "/src/relay.py"
STRING = "std_msgs/msg/String"
bad = 0


def ok(what, cond, detail=""):
    global bad
    bad += not cond
    print(f"{'ok  ' if cond else 'FAIL'}  {what}{'' if cond else ': ' + str(detail)[:400]}", flush=True)


class Local:
    """One local end, and our side of its session."""

    def __init__(self, send=(), hex="aaaaaaaaaaaaaaaa", read=True, side="here", **more):
        cfg = {"side": side, "hex": hex, "send": list(send), "dead_s": 6, **more}
        self.p = subprocess.Popen([sys.executable, RELAY, json.dumps(cfg)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        NEXT.clear(); self.frames, self.err, self.read, self.last = [], [], read, {}
        threading.Thread(target=self._err, daemon=True).start()
        if read:
            threading.Thread(target=self._out, daemon=True).start()
        self.raw(MAGIC); self.put(HELLO, b"{}")

    def _err(self):
        for l in self.p.stderr:
            l = l.decode(errors="replace").strip()
            if l.startswith("@@relay "):
                self.last = json.loads(l[8:])
            elif l:
                self.err.append(l)

    def _out(self):
        f = self.p.stdout; f.read(len(MAGIC))
        while h := f.read(5):
            n, k = struct.unpack("<IB", h); self.frames.append((k, f.read(n)))

    def raw(self, b):
        try:
            self.p.stdin.write(b); self.p.stdin.flush()
        except OSError:
            pass

    def put(self, k, b):
        self.raw(struct.pack("<IB", len(b), k) + b)

    def offer(self, i, name, ty=STRING):
        self.put(OFFER, json.dumps([i, name, ty, False, False]).encode())

    def beat(self, s):
        end = time.time() + s
        while time.time() < end:
            self.put(PING, struct.pack("<d", clock())); time.sleep(0.5)

    def rss(self):
        try:
            return int(open(f"/proc/{self.p.pid}/statm").read().split()[1]) * 4 // 1024
        except OSError:
            return 0

    def stop(self):
        self.p.kill(); self.p.wait()


def inside():
    import rclpy
    from std_msgs.msg import String
    rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
    n = rclpy.create_node("user")

    def topics(prefix):
        return sorted(t for t, _ in n.get_topic_names_and_types() if t.startswith(prefix))

    def spin(s, f=lambda: None):
        end = time.time() + s
        while time.time() < end:
            f(); rclpy.spin_once(n, timeout_sec=0.05)

    l = Local(send=["/goal"])
    for i, t in enumerate(["/good", "/goal", "/rosout_x", "/_hidden", "/parameter_events", "/a b", "//x", "/lablink_probe_0123456789abcdef_to_robot"]):
        l.offer(i + 1, t)
    l.offer(50, "/badtype", "os/msg/../x"); l.offer(51, "/nopkg", "nope_msgs/msg/X")
    l.put(DATA, head(999) + b"\0" * 20); l.beat(3)
    have = [t for t, _ in n.get_topic_names_and_types()]
    own = [i.node_name for t in ("/goal", "/_hidden", "/lablink_probe_0123456789abcdef_to_robot") for i in n.get_publishers_info_by_topic(t)]
    ok("an ordinary topic is offered here", "/good" in have, have)
    ok("names that go the other way, hidden or malformed ones are refused", not own and "/badtype" not in have and "/nopkg" not in have, (own, have))
    ok("still running", l.p.poll() is None, l.err)
    for i in range(3000):
        l.offer(1 if i % 2 else 100000 + i, f"/flood_{i}")
    l.beat(4)
    ok("repeated ids and floods stay within 300 topics", len(topics("/flood_")) <= 300, len(topics("/flood_")))
    l.stop()

    # A sender whose type has more fields at the end (a GO2's firmware and
    # SportModeState), and messages that are garbage.
    from geometry_msgs.msg import Point32
    from rclpy.serialization import deserialize_message, serialize_message
    from std_msgs.msg import UInt8
    got = []; l = Local(); time.sleep(1.5); l.offer(1, "/longer", "std_msgs/msg/UInt8"); l.offer(2, "/after")
    n.create_subscription(UInt8, "/longer", lambda m: got.append(m.data), 10)
    texts = []; n.create_subscription(String, "/after", lambda m: texts.append(m.data), 10)
    raw = serialize_message(UInt8(data=7))[:5]; keep = threading.Thread(target=lambda: l.beat(6), daemon=True); keep.start(); spin(3)
    for body in (raw + b"\0" * 283, b"", b"\0", b"\0\1\0", b"\xff" * 7, serialize_message(Point32())):
        l.put(DATA, head(1) + body)
    l.put(DATA, head(2) + serialize_message(String(data="still here"))); t = time.time(); spin(1.5)
    while not texts and l.p.poll() is None and time.time() - t < 15:  # an emulated computer is slow, which is not the question
        spin(0.5)
    print(f"      the message after them came within {time.time() - t:.1f} s", flush=True)
    ok("a message longer than its fixed-size type arrives", 7 in got, (got, l.err)); ok("bad messages do not end the relay", texts == ["still here"] and l.p.poll() is None, (texts, "ended", l.p.poll(), l.err, {k: v for k, v in l.last.items() if v})); l.stop()

    l = Local(read=False); big = struct.pack("<IB", 8 << 20, PING) + b"x" * (8 << 20)
    threading.Thread(target=lambda: [l.raw(big) for _ in range(200)], daemon=True).start()
    spin(3); ok("an oversized control frame ends the session", l.p.poll() is not None, l.rss()); l.stop()

    l = Local(read=False); peak = 0; one = struct.pack("<IB", 8, PING) + b"x" * 8

    def flood():
        while l.p.poll() is None:
            l.raw(one * 5000)
    threading.Thread(target=flood, daemon=True).start()
    end = time.time() + 12
    while time.time() < end and l.p.poll() is None:
        peak = max(peak, l.rss()); time.sleep(0.05)
    ok("a robot that floods and never reads is cut off, memory bounded", l.p.poll() is not None and peak < 400, (peak, l.p.poll())); l.stop()

    l = Local(); time.sleep(1.5); l.offer(1, "/bulk"); peak = 0
    n.create_subscription(String, "/bulk", lambda m: None, 1)
    body = b"\0\1\0\0" + struct.pack("<I", 30 << 20) + b"x" * ((30 << 20) - 1) + b"\0"

    def bulk():
        for _ in range(30):
            l.put(DATA, head(1) + body)
    threading.Thread(target=bulk, daemon=True).start()
    end = time.time() + 8
    while time.time() < end:
        peak = max(peak, l.rss()); time.sleep(0.05)
    ok("900 MB of messages in a burst stay within memory bounds", peak < int(os.environ.get("PEAK_MB", 700)), peak); l.stop()

    # Late messages: dropped, unless the topic is latched.
    got = {}; l = Local(); time.sleep(1.5); l.offer(1, "/cmd_late"); l.put(OFFER, json.dumps([2, "/map_late", STRING, False, True]).encode())
    for t in ("/cmd_late", "/map_late"):
        n.create_subscription(String, t, lambda m, t=t: got.setdefault(t, []).append(m.data), 10)
    keep = threading.Thread(target=lambda: l.beat(4), daemon=True); keep.start(); spin(2)
    for i in (1, 2):
        for late in (0, 5, 0.2):
            l.put(DATA, head(i, late) + serialize_message(String(data=str(late))))
    spin(1); ok("a message from before a stall is not published, a latched one is", got == {"/cmd_late": ["0", "0.2"], "/map_late": ["0", "5", "0.2"]}, got); l.stop()

    # Commands: `ros2 topic pub` latches them, which must not exempt them.
    from rclpy.qos import DurabilityPolicy, QoSProfile
    keep_last = QoSProfile(depth=10, durability=DurabilityPolicy.TRANSIENT_LOCAL)
    old = n.create_publisher(String, "/goal", keep_last); old.publish(String(data="old")); spin(0.3)
    l = Local(send=["/goal"]); l.want = lambda: [l.put(WANT, struct.pack("<I", json.loads(b)[0])) for k, b in list(l.frames) if k == OFFER and json.loads(b)[1] == "/goal"]
    threading.Thread(target=lambda: l.beat(9), daemon=True).start(); spin(2.5); l.want(); spin(1)
    heard = lambda: [deserialize_message(b[20:], String).data for k, b in list(l.frames) if k == DATA]
    first = heard(); old.publish(String(data="new")); spin(0.5); second = heard()
    ok("a command from before the relay is not sent to the robot, a new one is", (first, second) == ([], ["new"]), (first, second)); l.stop(); n.destroy_publisher(old)
    r = Local(side="robot", send=["/goal"]); acted = []; n.create_subscription(String, "/goal", lambda m: acted.append(m.data), 10)
    time.sleep(1.5); r.put(OFFER, json.dumps([1, "/goal", STRING, False, True]).encode()); threading.Thread(target=lambda: r.beat(4), daemon=True).start(); spin(2)
    for late in (0, 3):
        r.put(DATA, head(1, late) + serialize_message(String(data=str(late))))
    spin(2.5); said = [json.loads(b)["unpublished"] for k, b in r.frames if k == LOAD]
    ok("a late command is not published on the robot, latched or not, and is counted", acted == ["0"] and said[-1:] == [1], (acted, said)); r.stop()

    # A link that carries 400 kB/s of the 2 MB/s published.
    l = Local(send=["/small", "/huge"], read=False); small = n.create_publisher(String, "/small", 10); huge = n.create_publisher(String, "/huge", 10)
    seen, first = {}, []; done = []

    def slow():
        f = l.p.stdout; f.read(len(MAGIC)); ids = {}; total = 0
        while (h := f.read(5)) and not done:
            size, k = struct.unpack("<IB", h); b = f.read(size)
            if k == OFFER:
                i, name = json.loads(b)[:2]; ids[i] = name; l.put(WANT, struct.pack("<I", i))
            elif k == DATA:
                time.sleep(size / 400e3); total += size; l.put(ACK, struct.pack("<QQQ", total, 0, 0))
                i, stamp = struct.unpack_from("<Id", b); seen.setdefault(ids[i], []).append(clock() - stamp)
    threading.Thread(target=slow, daemon=True).start(); threading.Thread(target=lambda: l.beat(16), daemon=True).start()
    end = time.time() + 14
    while time.time() < end:
        small.publish(String(data="s" * 100)); huge.publish(String(data="h" * 100000)); spin(0.05)
    done.append(1); a, b = seen.get("/small", []), seen.get("/huge", [])
    ok("a slow link delays little and does not starve small topics", len(a) > 200 and len(b) > 20 and max(a[60:] or [9]) < 1.5 and sorted(b[10:] or [9])[len(b[10:]) // 2] < 1.2,
       (len(a), len(b), max(a or [0]), sorted(b or [0])[-5:], l.err)); l.stop()

    # The robot's end: rate limits, JPEG, and its report of the link.
    import io

    import PIL.Image
    from sensor_msgs.msg import CompressedImage, Image
    l = Local(side="robot", rates={"/fast": 5.0}, jpeg=["/cam", "/depth"]); fast = n.create_publisher(String, "/fast", 10); free = n.create_publisher(String, "/free", 10)
    cam = n.create_publisher(Image, "/cam", 10); depth = n.create_publisher(Image, "/depth", 10); ids = {}; wanted = set(); total = [0]

    def answer():  # want everything, acknowledge everything
        for k, b in list(l.frames):
            if k == OFFER and json.loads(b)[0] not in wanted:
                i, name, ty = json.loads(b)[:3]; ids[i] = (name, ty); wanted.add(i); l.put(WANT, struct.pack("<I", i))
        t = sum(len(b) for k, b in list(l.frames) if k == DATA)
        if t != total[0]:
            total[0] = t; l.put(ACK, struct.pack("<QQQ", t, 0, 0))
    red = Image(height=48, width=64, encoding="rgb8", step=200, data=(b"\xff\0\0" * 64 + b"\0" * 8) * 48); red.header.frame_id = "lens"
    end = time.time() + 7; begin = None
    while time.time() < end:
        for p in (fast, free):
            p.publish(String(data="x"))
        cam.publish(red); depth.publish(Image(height=4, width=4, encoding="16UC1", step=8, data=b"\0" * 32)); l.put(PING, struct.pack("<d", clock())); spin(0.02); answer()
        if begin is None and len(wanted) >= 5:
            spin(0.5); answer(); begin = (time.time(), len(l.frames))
    got = {}
    for k, b in l.frames[begin[1]:]:
        if k == DATA:
            got.setdefault(ids[struct.unpack_from("<I", b)[0]][0], []).append(b[20:])
    s = time.time() - begin[0]; rate = {k: len(v) / s for k, v in got.items()}
    ok("a rate limit holds, other topics are untouched", 2 <= rate["/fast"] <= 5.6 and rate["/free"] > 1.8 * rate["/fast"] and abs(len(got["/free"]) - len(got["/cam"])) <= 1, rate)
    c = deserialize_message(got["/cam/compressed"][-1], CompressedImage); im = PIL.Image.open(io.BytesIO(bytes(c.data)))
    ok("a camera is offered as JPEG beside the raw topic", (im.size, im.format, c.header.frame_id, c.format) == ((64, 48), "JPEG", "lens", "rgb8; jpeg compressed bgr8") and im.getpixel((5, 5))[0] > 240 and im.getpixel((63, 5))[2] < 20
       and ("/cam", "sensor_msgs/msg/Image") in ids.values(), (im.size, c.format, im.getpixel((5, 5)), ids))
    load = [json.loads(b) for k, b in l.frames if k == LOAD][-1]
    ok("the robot reports the link, what it left out and what it cannot do", load["rate_bps"] > 1000 and not load["full"] and load["thinned"] > 20 and "/cam" in load["traffic_bps"] and any("16UC1" in x for x in load["problems"]), load); l.stop()

    l = Local(); time.sleep(8); ok("silence ends it", l.p.poll() is not None and any("no sign" in e for e in l.err), l.err); l.stop()

    # Robot A publishes /cmd; robot B may be sent /cmd from here.
    b = Local(send=["/cmd"], hex="b" * 16); pub = n.create_publisher(String, "/cmd", 10)
    sent = lambda: [json.loads(x)[1] for k, x in b.frames if k == OFFER]
    stop = []
    threading.Thread(target=lambda: [b.put(PING, struct.pack("<d", clock())) or time.sleep(0.5) for _ in range(200) if not stop], daemon=True).start()
    spin(3); ok("the user's own topic is offered to the robot", "/cmd" in sent(), sent())
    # A single large order on an idle link, on four topics.
    c = Local(send=[f"/big{k}" for k in range(4)], hex="c" * 16); threading.Thread(target=lambda: c.beat(40), daemon=True).start(); ps = [n.create_publisher(String, f"/big{k}", 10) for k in range(4)]
    # Until it is ready, not for a fixed time: on a busy computer a program takes seconds to start.
    offered = lambda: [json.loads(x)[:2] for k, x in c.frames if k == OFFER]; t0 = time.time()
    while len(offered()) < 4 and time.time() - t0 < 20:
        spin(0.1)
    t1 = time.time() - t0
    for i, name in offered():
        c.put(WANT, struct.pack("<I", i))
    while not all(p.get_subscription_count() for p in ps) and time.time() - t0 < 30:
        spin(0.1)
    spin(1); ready = f"offered {len(offered())} after {t1:.1f} s, subscribed after {time.time() - t0 - 1:.1f} s"; print("     ", ready, flush=True)
    for p in ps:
        p.publish(String(data="x" * 300_000)); spin(0.7); c.put(ACK, struct.pack("<QQQ", sum(len(x) for k, x in c.frames if k == DATA), 0, 0))
    big = [len(x) for k, x in c.frames if k == DATA]; ok("a single large order is carried, four of four", len(big) == 4 and min(big) > 300_000, (big, ready)); c.stop()
    a = Local(hex="a" * 16); threading.Thread(target=lambda: a.beat(20), daemon=True).start(); time.sleep(1); a.offer(1, "/cmd"); spin(4)
    ok("held back while another robot publishes the same name here", any(k == GONE for k, _ in b.frames) and "/cmd" in b.last.get("conflicts", []) or spin(5) or "/cmd" in b.last.get("conflicts", []), (b.last, [k for k, _ in b.frames if k == GONE]))
    before = len(sent()); a.stop()
    for _ in range(35):  # a killed node leaves the graph when its lease ends (20 s)
        spin(1)
        if len(sent()) > before:
            break
    ok("offered again once that ended", len(sent()) > before, sent())
    stop.append(1); b.stop()
    print("failed:", bad); os._exit(bool(bad))


if __name__ == "__main__":
    if "--inside" in sys.argv:
        inside()
    # Each in a container without a network, so they can run side by side.
    ps = [(f"{d} {rmw}", subprocess.Popen(["docker", "run", "--rm", "--network", "none", "--memory", "3g", "-u", "lab", "-e", "HOME=/home/lab", "-v", f"{HERE}:/h:ro",
                                "-v", f"{HERE.parent.parent}/crates/lablink-ros/src/py:/src:ro", f"lablink-ros-harness:{d}", "bash", "-c",
                                f". /opt/ros/{d}/setup.bash; export ROS_LOCALHOST_ONLY=1 RMW_IMPLEMENTATION={rmw}; exec python3 -B /h/relay_protocol.py --inside"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)) for d in ("humble", "jazzy") for rmw in ("rmw_fastrtps_cpp", "rmw_cyclonedds_cpp")]
    r = 0
    for d, p in ps:
        print("==", d, flush=True); print(p.communicate()[0], end="", flush=True); r |= p.returncode
    sys.exit(r)
