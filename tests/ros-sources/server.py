"""The simulated robot's servers: a service, a node with parameters, an action.
Logs every call it carries out."""
import sys, time
import rclpy
from example_interfaces.action import Fibonacci
from rclpy.action import ActionServer, CancelResponse
from rclpy.callback_groups import ReentrantCallbackGroup
from rclpy.executors import MultiThreadedExecutor
from rclpy.node import Node
from std_srvs.srv import SetBool

rclpy.init(args=sys.argv)
n = Node("robot_server")
n.declare_parameter("speed", 5)
say = lambda *a: print(*a, flush=True)


def set_bool(q, r):
    say("CALL", q.data)
    r.success, r.message = True, "arm %s" % q.data
    return r


def forbidden(q, r):
    say("FORBIDDEN CALL", q.data)
    return r


def run(goal):
    say("GOAL", goal.request.order)
    f = Fibonacci.Feedback()
    f.sequence = [0, 1]
    for i in range(1, goal.request.order):
        if goal.is_cancel_requested:
            goal.canceled()
            say("CANCELED")
            return Fibonacci.Result()
        f.sequence.append((f.sequence[i] + f.sequence[i - 1]) % 1000000)
        goal.publish_feedback(f)
        time.sleep(0.3)
    goal.succeed()
    r = Fibonacci.Result()
    r.sequence = f.sequence
    return r


g = ReentrantCallbackGroup()
n.create_service(SetBool, "/arm", set_bool)
n.create_service(SetBool, "/shutdown", forbidden)
a = ActionServer(n, Fibonacci, "/fibonacci", run, cancel_callback=lambda _: CancelResponse.ACCEPT, callback_group=g)
ex = MultiThreadedExecutor(4)
ex.add_node(n)
ex.spin()
