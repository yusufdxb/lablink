"""The simulated robot's node: publishes /chatter at 5 Hz and, best effort,
/scan_like; logs what it receives on /from_ws. Never restarted by a test
unless the scenario is about a restart."""
import sys
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy
from std_msgs.msg import String

rclpy.init(args=sys.argv)
n = Node("robot_node")
pub = n.create_publisher(String, "/chatter", 10)
be = n.create_publisher(String, "/scan_like", QoSProfile(depth=5, reliability=ReliabilityPolicy.BEST_EFFORT))
n.create_subscription(String, "/from_ws", lambda m: print("GOT", m.data, flush=True), 10)


def tick():
    pub.publish(String(data="hi"))
    be.publish(String(data="scan"))


n.create_timer(0.2, tick)
rclpy.spin(n)
