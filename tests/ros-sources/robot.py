"""A simulated robot with the usual topics, their usual rates, sizes and QoS.
Every message carries its number, so that a client can tell what it missed.
What it is told to do, it only writes down.
  robot.py LOG [--camera] [--seconds N]"""
import array, math, sys, time
import rclpy
from geometry_msgs.msg import TransformStamped, Twist
from nav_msgs.msg import OccupancyGrid, Odometry
from rclpy.executors import SingleThreadedExecutor
from rclpy.node import Node
from rclpy.qos import DurabilityPolicy, QoSProfile, ReliabilityPolicy
from sensor_msgs.msg import BatteryState, CameraInfo, CompressedImage, Image, Imu, JointState, LaserScan, PointCloud2, PointField
from std_msgs.msg import Header
from std_srvs.srv import SetBool
from tf2_msgs.msg import TFMessage

log = open(sys.argv[1], "a", buffering=1)
say = lambda *a: print("%.6f" % time.time(), *a, file=log)
rclpy.init(args=["--ros-args"])
n = Node("sim_robot"); n.declare_parameter("speed", 5)
SENSOR = QoSProfile(depth=5, reliability=ReliabilityPolicy.BEST_EFFORT)
LATCHED = QoSProfile(depth=1, reliability=ReliabilityPolicy.RELIABLE, durability=DurabilityPolicy.TRANSIENT_LOCAL)
sent = {}


def head(topic):
    sent[topic] = sent.get(topic, 0) + 1
    h = Header(); h.stamp = n.get_clock().now().to_msg(); h.frame_id = str(sent[topic]); return h


def every(hz, topic, T, make, qos):
    p = n.create_publisher(T, topic, qos)
    n.create_timer(1.0 / hz, lambda: p.publish(make(topic)))


def scan(t): m = LaserScan(header=head(t), angle_min=-math.pi, angle_max=math.pi, range_max=12.0); m.angle_increment = 2 * math.pi / 720; m.ranges = array.array("f", [2.0] * 720); return m
def odom(t): m = Odometry(header=head(t), child_frame_id="base"); m.pose.pose.orientation.w = 1.0; return m
def tf(t): x = TransformStamped(header=head(t), child_frame_id="base"); x.transform.rotation.w = 1.0; return TFMessage(transforms=[x])
def joints(t): return JointState(header=head(t), name=["j%d" % i for i in range(12)], position=[0.1] * 12, velocity=[0.0] * 12, effort=[0.0] * 12)
CLOUD, JPEG, RAW, GRID = bytes(130000), bytes(range(256)) * 160, bytes(640 * 480 * 3), array.array("b", [0] * 40000)
def cloud(t): return PointCloud2(header=head(t), height=1, width=8125, point_step=16, row_step=130000, fields=[PointField(name=c, offset=4 * i, datatype=7, count=1) for i, c in enumerate("xyz")], data=CLOUD, is_dense=True)


every(10, "/scan", LaserScan, scan, SENSOR); every(50, "/odom", Odometry, odom, 10); every(50, "/tf", TFMessage, tf, 100)
every(200, "/imu", Imu, lambda t: Imu(header=head(t)), SENSOR); every(50, "/joint_states", JointState, joints, 10)
every(1, "/battery_state", BatteryState, lambda t: BatteryState(header=head(t), voltage=24.1), 10)
every(10, "/pointcloud", PointCloud2, cloud, SENSOR); every(15, "/camera/camera_info", CameraInfo, lambda t: CameraInfo(header=head(t), width=640, height=480), SENSOR)
every(15, "/camera/image_raw/compressed", CompressedImage, lambda t: CompressedImage(header=head(t), format="jpeg", data=JPEG), SENSOR)
if "--camera" in sys.argv: every(15, "/camera/image_raw", Image, lambda t: Image(header=head(t), width=640, height=480, encoding="rgb8", step=1920, data=RAW), SENSOR)
n.create_publisher(OccupancyGrid, "/map", LATCHED).publish((lambda m: (setattr(m.info, "width", 200), setattr(m.info, "height", 200), m)[-1])(OccupancyGrid(header=head("/map"), data=GRID)))
static = TransformStamped(header=head("/tf_static"), child_frame_id="laser"); static.transform.rotation.w = 1.0
n.create_publisher(TFMessage, "/tf_static", LATCHED).publish(TFMessage(transforms=[static]))
n.create_subscription(Twist, "/cmd_vel", lambda m: say("CMD", m.linear.x), 10)


def arm(q, r):
    say("CALL", q.data); r.success, r.message = True, "arm %s" % q.data; return r


n.create_service(SetBool, "/arm", arm)
end = time.time() + (float(sys.argv[sys.argv.index("--seconds") + 1]) if "--seconds" in sys.argv else 1e9)
ex = SingleThreadedExecutor(); ex.add_node(n)
while rclpy.ok() and time.time() < end: ex.spin_once(timeout_sec=0.5)
say("SENT", sent)
