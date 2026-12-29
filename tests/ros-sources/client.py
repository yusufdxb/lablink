"""Listens to robot.py's topics and says, for each: rate, missed, doubled, and
how far apart messages came. One line of JSON. client.py SECONDS [TOPIC ...]"""
import json, sys, time
import rclpy
from rclpy.executors import SingleThreadedExecutor
from rclpy.node import Node
from rclpy.qos import DurabilityPolicy, QoSProfile, ReliabilityPolicy
from rosidl_runtime_py.utilities import get_message

WANT = {"/scan": 10, "/odom": 50, "/tf": 50, "/imu": 200, "/joint_states": 50, "/battery_state": 1, "/pointcloud": 10, "/camera/camera_info": 15,
        "/camera/image_raw/compressed": 15, "/camera/image_raw": 15, "/map": 0, "/tf_static": 0}
rclpy.init(); n = Node("client"); t0 = time.monotonic(); got = {}
ex = SingleThreadedExecutor(); ex.add_node(n)
topics = sys.argv[2:] or list(WANT)


def listen(t):
    infos = n.get_publishers_info_by_topic(t)
    if not infos: return
    q = infos[0].qos_profile; r = got[t] = dict(seq=[], at=[], type=infos[0].topic_type)

    def cb(m, r=r): h = m.transforms[0].header if hasattr(m, "transforms") else m.header; r["seq"].append(int(h.frame_id)); r["at"].append(time.monotonic())
    n.create_subscription(get_message(infos[0].topic_type), t, cb, QoSProfile(depth=100, reliability=q.reliability, durability=q.durability if q.durability in (DurabilityPolicy.VOLATILE, DurabilityPolicy.TRANSIENT_LOCAL) else DurabilityPolicy.VOLATILE))


first = None
while time.monotonic() - t0 < 15 and len(got) < len(topics):
    for t in topics:
        if t not in got: listen(t)
    ex.spin_once(timeout_sec=0.05)
s = float(sys.argv[1]); end = time.monotonic() + s
while time.monotonic() < end: ex.spin_once(timeout_sec=0.05)
out = {}
for t in topics:
    r = got.get(t)
    if not r or not r["seq"]: out[t] = dict(n=0, seen=bool(r)); continue
    q, a = r["seq"], r["at"]; span = a[-1] - a[0]; gaps = sorted(y - x for x, y in zip(a, a[1:]))
    out[t] = dict(n=len(q), hz=round((len(q) - 1) / span, 1) if span > 0 else 0, want=WANT[t], missed=max(q) - min(q) + 1 - len(set(q)), doubled=len(q) - len(set(q)), first_s=round(a[0] - t0, 2),
                  gap_p99_ms=round(gaps[int(len(gaps) * .99)] * 1000, 1) if gaps else None)
print("@@client " + json.dumps(out), flush=True)
