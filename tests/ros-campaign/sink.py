"""A simulated robot's command input: counts what arrives on /sim_cmd, by the
tag in the message. It moves nothing; the topic exists on no real robot."""
import collections, json, sys
import rclpy
from std_msgs.msg import String

rclpy.init(); n = rclpy.create_node("sim_command_sink"); c = collections.Counter()


def cb(m):
    c[m.data] += 1; open("/tmp/sink.json", "w").write(json.dumps(c))


open("/tmp/sink.json", "w").write("{}")
n.create_subscription(String, "/sim_cmd", cb, 50)
if len(sys.argv) > 1:  # this robot also publishes on its own command topic
    p = n.create_publisher(String, "/sim_cmd", 10); n.create_timer(0.1, lambda: p.publish(String(data=sys.argv[1])))
rclpy.spin(n)
