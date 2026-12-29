"""Publishes /cmd at 20 Hz from the workstation: `<tag>-<seq> <time>`."""
import sys, time
import rclpy
from rclpy.node import Node
from std_msgs.msg import String

tag, seconds = sys.argv[1], float(sys.argv[2])
rclpy.init(args=[])
n = Node("commander_" + tag)
pub = n.create_publisher(String, "/cmd", 10)
end, i = time.time() + seconds, 0
while time.time() < end:
    i += 1
    pub.publish(String(data=f"{tag}-{i} {time.time_ns()}"))
    rclpy.spin_once(n, timeout_sec=0)
    time.sleep(0.05)
print("SENT", i, flush=True)
