"""A robot node for the switching test: publishes a numbered, stamped /state
at 50 Hz and logs every /cmd it gets with the time it came: `CMD seq sent got`."""
import sys, time
import rclpy
from rclpy.node import Node
from std_msgs.msg import String

rclpy.init(args=sys.argv)
n = Node("robot_talker")
pub = n.create_publisher(String, "/state", 10)
i = [0]


def tick():
    i[0] += 1
    pub.publish(String(data=f"{i[0]} {time.time_ns()}"))


n.create_timer(0.02, tick)
n.create_subscription(String, "/cmd", lambda m: print("CMD", m.data, time.time_ns(), flush=True), 100)
rclpy.spin(n)
