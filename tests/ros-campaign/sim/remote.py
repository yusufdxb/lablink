"""What a remote operator's program does, run in the environment LabLink
provides (`lablink ros exec robot -- python3 remote.py ...`). Prints one line
"@@{json}". Only for the simulated robot: it steers.

  survey SECONDS          topics, nodes, services, actions, and what arrives
  services                calls that read, and one that clears a costmap
  nav X Y [CANCEL_S [LIMIT_S]]    NavigateToPose; cancels after CANCEL_S (0: never)
  vel VX WZ SECONDS HZ FIRST      numbered velocity commands, then a stop
  goalpose X Y            the topic RViz uses, once
"""
import collections, hashlib, json, math, os, sys, time
import rclpy
from geometry_msgs.msg import PoseStamped, Twist
from rclpy.action import ActionClient, get_action_names_and_types
from rclpy.qos import DurabilityPolicy, QoSProfile, ReliabilityPolicy
from rclpy.time import Time

rclpy.init(); n = rclpy.create_node("remote_operator"); T0 = time.time(); ev = []
say = lambda **v: print("@@" + json.dumps(v), flush=True)
log = lambda what, **v: ev.append(dict(t=round(time.time(), 4), e=what, **v))


def until(f, limit):
    e = time.time() + limit
    while time.time() < e:
        if f():
            return True
        rclpy.spin_once(n, timeout_sec=0.05)
    return bool(f())


def ready():
    """Connected to the robot; the test may now break the path before the order."""
    if float(os.environ.get("OP_WAIT", 0)):
        say(ready=time.time()); until(lambda: False, float(os.environ["OP_WAIT"]))


def survey(sec):
    from nav_msgs.msg import OccupancyGrid, Odometry, Path
    from rosgraph_msgs.msg import Clock
    from sensor_msgs.msg import LaserScan
    from tf2_msgs.msg import TFMessage
    from tf2_ros import Buffer, TransformListener
    c = collections.Counter(); st = collections.defaultdict(list); clock = [0.0]; maps = {}; bad = []
    sec_of = lambda s: s.sec + s.nanosec * 1e-9

    def on(name, h=None):
        def f(m):
            c[name] += 1
            if h:
                s = sec_of(h(m))
                if st[name] and s < st[name][-1][0]:
                    bad.append(name)
                st[name].append((s, clock[0], time.time()))
        return f
    n.create_subscription(Clock, "/clock", lambda m: (clock.__setitem__(0, sec_of(m.clock)), c.update(["/clock"])), QoSProfile(depth=10, reliability=ReliabilityPolicy.BEST_EFFORT))
    n.create_subscription(Odometry, "/odom", on("/odom", lambda m: m.header.stamp), 50)
    n.create_subscription(LaserScan, "/scan", on("/scan", lambda m: m.header.stamp), QoSProfile(depth=20, reliability=ReliabilityPolicy.BEST_EFFORT))
    n.create_subscription(TFMessage, "/tf", on("/tf"), 100)
    n.create_subscription(OccupancyGrid, "/local_costmap/costmap", on("/local_costmap/costmap"), 10)
    n.create_subscription(OccupancyGrid, "/map", lambda m: maps.update(size=[m.info.width, m.info.height], md5=hashlib.md5(bytes(x & 255 for x in m.data)).hexdigest()),
                          QoSProfile(depth=1, durability=DurabilityPolicy.TRANSIENT_LOCAL))
    b = Buffer(); TransformListener(b, n); until(lambda: c["/odom"] and c["/scan"] and maps and b.can_transform("map", "base_scan", Time()), 20); a = time.time(); c.clear(); st.clear(); bad.clear()
    tf_ok = tf_no = 0; age = []; e = a + sec; nxt = a
    while time.time() < e:
        rclpy.spin_once(n, timeout_sec=0.02)
        if time.time() >= nxt:
            nxt += 0.2
            try:
                x = b.lookup_transform("map", "base_scan", Time()); tf_ok += 1; age.append(clock[0] - sec_of(x.header.stamp))
            except Exception:
                tf_no += 1
    d = time.time() - a; lag = {k: sorted(y - x for x, y, _ in v)[len(v) // 2] for k, v in st.items() if v}
    say(start=a, seconds=round(d, 2), hz={k: round(v / d, 2) for k, v in c.items()}, map=maps, tf_ok=tf_ok, tf_failed=tf_no, tf_age_s=round(sorted(age)[len(age) // 2], 3) if age else None,
        stamp_lag_simsec={k: round(v, 3) for k, v in lag.items()}, out_of_order=collections.Counter(bad), topics=sorted(x for x, _ in n.get_topic_names_and_types()), nodes=sorted(n.get_node_names()),
        services=sorted(x for x, _ in n.get_service_names_and_types()), actions=sorted(x for x, _ in get_action_names_and_types(n)))


def services():
    from lifecycle_msgs.srv import GetState
    from nav_msgs.srv import GetMap
    from rcl_interfaces.srv import GetParameters
    out = {}

    def call(T, name, req, show):
        cl = n.create_client(T, name); t = time.time()
        if not until(cl.service_is_ready, 8):
            out[name] = dict(ok=False, why="no such service within 8 s"); return
        f = cl.call_async(req); ok = until(f.done, 10); out[name] = dict(ok=ok, ms=round((time.time() - t) * 1e3), value=show(f.result()) if ok else None)
    call(GetMap, "/map_server/map", GetMap.Request(), lambda r: hashlib.md5(bytes(x & 255 for x in r.map.data)).hexdigest())
    for x in ("controller_server", "bt_navigator", "amcl"):
        call(GetState, f"/{x}/get_state", GetState.Request(), lambda r: r.current_state.label)
    call(GetParameters, "/controller_server/get_parameters", GetParameters.Request(names=["controller_frequency"]), lambda r: r.values[0].double_value)
    try:
        from nav2_msgs.srv import ClearEntireCostmap
        call(ClearEntireCostmap, "/local_costmap/clear_entirely_local_costmap", ClearEntireCostmap.Request(), lambda r: "cleared")
    except ImportError as e:
        out["nav2_msgs"] = dict(ok=False, why=str(e))
    say(services=out)


def goal(x, y):
    p = PoseStamped(); p.header.frame_id = "map"; p.pose.position.x, p.pose.position.y, p.pose.orientation.w = x, y, 1.0; return p


def nav(x, y, cancel=0.0, limit=120.0):
    from nav2_msgs.action import NavigateToPose
    a = ActionClient(n, NavigateToPose, "navigate_to_pose"); fb = [0, None]
    if not until(a.server_is_ready, 15):
        say(error="no action server within 15 s"); return
    ready(); f = a.send_goal_async(NavigateToPose.Goal(pose=goal(x, y)), feedback_callback=lambda m: fb.__setitem__(slice(None), [fb[0] + 1, round(m.feedback.distance_remaining, 2)])); log("sent")
    say(sent=time.time())
    if not until(f.done, 15):
        say(error="no answer to the goal within 15 s", events=ev); return
    h = f.result(); log("accepted" if h.accepted else "rejected", id="".join("%02x" % b for b in h.goal_id.uuid)[:12]); r = h.get_result_async(); t = time.time()
    if cancel:
        until(r.done, cancel); k = h.cancel_goal_async(); log("cancel-sent"); ok = until(k.done, 15); log("cancel-answer", accepted=len(k.result().goals_canceling) if ok else None)
    done = until(r.done, limit - (time.time() - t)); log("result" if done else "no-result", status=r.result().status if done else None)
    say(events=ev, feedback=fb[0], remaining=fb[1], status=r.result().status if done else None)


def vel(vx, wz, sec, hz, first):
    p = n.create_publisher(Twist, "/cmd_vel", 10); found = until(lambda: p.get_subscription_count() > 0, 15); i, sent, t = first, [], time.time()
    while time.time() < t + sec:
        m = Twist(); m.linear.x, m.angular.z, m.linear.z = vx, wz, float(i); p.publish(m); sent.append((i, round(time.time(), 4))); i += 1
        e = t + (i - first) / hz
        while time.time() < e:
            rclpy.spin_once(n, timeout_sec=max(0.0, min(0.05, e - time.time())))
    for _ in range(5):
        m = Twist(); m.linear.z = float(i); p.publish(m); sent.append((i, round(time.time(), 4))); i += 1; until(lambda: False, 0.1)
    until(lambda: False, 1.0); say(found=found, sent=sent)


def goalpose(x, y):
    p = n.create_publisher(PoseStamped, "/goal_pose", 10); ok = until(lambda: p.get_subscription_count() > 0, 15); until(lambda: False, 0.5); ready(); p.publish(goal(x, y)); t = time.time(); until(lambda: False, 1.5); say(found=ok, sent=t)


f = globals()[sys.argv[1]]; f(*[float(a) for a in sys.argv[2:]][:4], *[int(a) for a in sys.argv[6:]])
