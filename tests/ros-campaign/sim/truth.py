"""On the simulated robot, for the tests: what really happened. Writes one
JSON line per event to /tmp/truth.jsonl, with this computer's clock:
  p  where the physics engine has the robot, and how fast it moves
  c  a velocity command that arrived; "n" is the sender's number, 0 for Nav2
  g  a goal pose that arrived on /goal_pose
  a  the state of every navigation goal the robot knows of
It never publishes."""
import json, math, time
import rclpy
from action_msgs.msg import GoalStatusArray
from gazebo_msgs.msg import ModelStates
from geometry_msgs.msg import PoseStamped, Twist
from rclpy.qos import DurabilityPolicy, QoSProfile

rclpy.init(); n = rclpy.create_node("sim_truth"); open("/tmp/truth.jsonl", "w").close(); f = open("/tmp/truth.jsonl", "a", buffering=1)  # to append: the endurance test shortens it
w = lambda k, **v: f.write(json.dumps(dict(k=k, t=round(time.time(), 4), **v)) + "\n")


def pose(m):
    if "turtlebot3_waffle" in m.name:
        i = m.name.index("turtlebot3_waffle"); p, q, v = m.pose[i].position, m.pose[i].orientation, m.twist[i]
        w("p", x=round(p.x, 4), y=round(p.y, 4), yaw=round(2 * math.atan2(q.z, q.w), 4), v=round(math.hypot(v.linear.x, v.linear.y), 4), w=round(v.angular.z, 4))


last = [None]


def goals(m):
    s = [["".join("%02x" % b for b in x.goal_info.goal_id.uuid)[:12], x.status] for x in m.status_list]
    if s != last[0]:
        last[0] = s; w("a", goals=s)


n.create_subscription(ModelStates, "/gazebo/model_states", pose, 10)
n.create_subscription(Twist, "/cmd_vel", lambda m: w("c", n=int(m.linear.z), x=round(m.linear.x, 3), z=round(m.angular.z, 3)), 200)
n.create_subscription(PoseStamped, "/goal_pose", lambda m: w("g", x=m.pose.position.x, y=m.pose.position.y), 50)
n.create_subscription(GoalStatusArray, "/navigate_to_pose/_action/status", goals, QoSProfile(depth=10, durability=DurabilityPolicy.TRANSIENT_LOCAL))
rclpy.spin(n)
