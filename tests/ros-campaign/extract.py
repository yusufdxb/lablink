#!/usr/bin/env python3
"""Make a replay clip from recorded rosbag2 (sqlite3) files: only the sensor
topics below, never a command, request, lease or authority topic, whatever
the recording holds. Clips hold lab recordings: keep them out of git.

  extract.py OUT.clip --seconds 20 --skip 10 BAG.db3 [BAG.db3 ...]
"""
import argparse
import re
import sqlite3
import struct

# topic: (type, the message starts with a sec/nanosec stamp)
ALLOW = {
    "/utlidar/cloud": ("sensor_msgs/msg/PointCloud2", True),
    "/lowstate": ("unitree_go/msg/LowState", False),
    "/sportmodestate": ("unitree_go/msg/SportModeState", True),
    "/utlidar/robot_odom": ("nav_msgs/msg/Odometry", True),
    "/utlidar/imu": ("sensor_msgs/msg/Imu", True),
    "/scan": ("sensor_msgs/msg/LaserScan", True),
    "/tf": ("tf2_msgs/msg/TFMessage", False),
    "/camera/image_raw": ("sensor_msgs/msg/Image", True),
    "/camera/image_raw/compressed": ("sensor_msgs/msg/CompressedImage", True),
    "/odom": ("nav_msgs/msg/Odometry", True),
}


def main():
    p = argparse.ArgumentParser(); p.add_argument("out"); p.add_argument("bags", nargs="+")
    p.add_argument("--seconds", type=float, default=20); p.add_argument("--skip", type=float, default=10)
    a = p.parse_args(); topics = {}
    for b in a.bags:
        c = sqlite3.connect(f"file:{b}?mode=ro&immutable=1", uri=True)
        t0 = c.execute("select min(timestamp) from messages").fetchone()[0] + int(a.skip * 1e9)
        for i, name, ty, qos in c.execute("select id,name,type,offered_qos_profiles from topics").fetchall():
            if name not in ALLOW or name in topics or ALLOW[name][0] != ty:
                continue
            rows = c.execute("select timestamp,data from messages where topic_id=? and timestamp>=? and timestamp<? order by timestamp",
                             (i, t0, t0 + int(a.seconds * 1e9))).fetchall()
            if rows:
                be = re.search(r"reliability: (2|best_effort)", qos or ""); tl = re.search(r"durability: (1|transient_local)", qos or "")
                topics[name] = (ty, not be, bool(tl), ALLOW[name][1], [(t - t0, d) for t, d in rows])
    s = lambda x: struct.pack("<I", len(x)) + x.encode()
    with open(a.out, "wb") as f:
        f.write(s("LLCLIP1") + struct.pack("<QI", int(a.seconds * 1e9), len(topics)))
        for n, (ty, r, tl, st, rows) in topics.items():
            f.write(s(n) + s(ty) + struct.pack("<BBBI", r, tl, st, len(rows)))
            for t, d in rows:
                f.write(struct.pack("<QI", t, len(d)) + d)
            print(f"{n:28} {ty:34} {len(rows) / a.seconds:7.1f} Hz {sum(len(d) for _, d in rows) * 8 / a.seconds / 1e6:7.2f} Mb/s {'reliable' if r else 'best effort'}")


main()
