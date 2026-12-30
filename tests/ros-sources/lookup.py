"""An action with a type that every ROS 2 installation has (tf2_msgs), for real
computers on which nothing may be installed.
  lookup.py server LOG     takes 0.2 s for each second of `timeout`; can be cancelled
  lookup.py client N       N goals that end, N that are cancelled; one line of JSON"""
import json, sys, time
import rclpy
from action_msgs.msg import GoalStatus
from rclpy.action import ActionClient, ActionServer, CancelResponse
from rclpy.callback_groups import ReentrantCallbackGroup
from rclpy.executors import MultiThreadedExecutor
from tf2_msgs.action import LookupTransform as L

rclpy.init(); n = rclpy.create_node("lookup_" + sys.argv[1])
if sys.argv[1] == "server":
    log = open(sys.argv[2], "a", buffering=1)

    def run(g):
        print("GOAL", g.request.target_frame, file=log)
        for _ in range(max(1, g.request.timeout.sec)):
            if g.is_cancel_requested: g.canceled(); print("CANCELED", g.request.target_frame, file=log); return L.Result()
            time.sleep(0.2)
        g.succeed(); r = L.Result(); r.transform.child_frame_id = g.request.target_frame; return r
    a = ActionServer(n, L, "/lookup", run, cancel_callback=lambda _: CancelResponse.ACCEPT, callback_group=ReentrantCallbackGroup())
    ex = MultiThreadedExecutor(4); ex.add_node(n); ex.spin()
c = ActionClient(n, L, "/lookup"); out = dict(done=0, right=0, canceled=0, accepted=0); wait = lambda f, s: (rclpy.spin_until_future_complete(n, f, timeout_sec=s), f.result())[1]
assert c.wait_for_server(15), "no server"
for cancel in (False, True):
    for i in range(int(sys.argv[2])):
        g = L.Goal(target_frame=f"{'c' if cancel else 'g'}{i}"); g.timeout.sec = 50 if cancel else 2
        h = wait(c.send_goal_async(g), 5); out["accepted"] += bool(h and h.accepted); r = h.get_result_async()
        if cancel: t = time.time(); [rclpy.spin_once(n, timeout_sec=.05) for _ in iter(lambda: time.time() - t < .5, False)]; wait(h.cancel_goal_async(), 5)
        x = wait(r, 8); out["done"] += bool(x and x.status == GoalStatus.STATUS_SUCCEEDED); out["right"] += bool(x and x.result.transform.child_frame_id == g.target_frame); out["canceled"] += bool(x and x.status == GoalStatus.STATUS_CANCELED)
print("@@lookup " + json.dumps(out), flush=True)
