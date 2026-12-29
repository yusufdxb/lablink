"""An action client that cancels its goal after 2 s and waits for the answer."""
import time
import rclpy
from action_msgs.msg import GoalStatus
from example_interfaces.action import Fibonacci
from rclpy.action import ActionClient

rclpy.init()
n = rclpy.create_node("canceler")
c = ActionClient(n, Fibonacci, "/fibonacci")
assert c.wait_for_server(10), "no server"
seen = []
f = c.send_goal_async(Fibonacci.Goal(order=60), feedback_callback=seen.append)
rclpy.spin_until_future_complete(n, f, timeout_sec=5)
r = f.result().get_result_async()
t = time.time()
while time.time() - t < 2:
    rclpy.spin_once(n, timeout_sec=0.1)
x = f.result().cancel_goal_async()
rclpy.spin_until_future_complete(n, x, timeout_sec=5)
rclpy.spin_until_future_complete(n, r, timeout_sec=5)
print("feedback", len(seen), "canceling", len(x.result().goals_canceling), "ended", r.result().status == GoalStatus.STATUS_CANCELED)
