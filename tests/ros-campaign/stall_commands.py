#!/usr/bin/env python3
"""The operator's end of the relay stands still for 5 s while numbered
commands are sent. No old one may be carried out afterwards.

  stall_commands.py BIN
"""
import sys

from camp import *

SINK = """import rclpy,time
from std_msgs.msg import String
rclpy.init(); n=rclpy.create_node("sink"); f=open("/tmp/sink.log","w",buffering=1)
n.create_subscription(String,"/sim_cmd",lambda m: f.write("%s %.4f\\n"%(m.data,time.time())),50); rclpy.spin(n)"""
SEND = """import rclpy,time
from std_msgs.msg import String
rclpy.init(); n=rclpy.create_node("operator"); p=n.create_publisher(String,"/sim_cmd",10)
while p.get_subscription_count()<1: rclpy.spin_once(n,timeout_sec=.1)
time.sleep(1); print("go",flush=True)
for i in range(240):
    p.publish(String(data="%d %.4f"%(i,time.time()))); time.sleep(.05)
time.sleep(1)"""
clean(); budget(8, 6); net = Net(); r = Robot(net, cpus=2, mem="1g"); r.on(f"cat > /tmp/s.py <<'X'\n{SINK}\nX"); r.ros("python3 /tmp/s.py", "sinkrun"); r.isolate()
c = Client(net, 1, "humble", [r], sys.argv[1]); c.ready(r); v = c.connect(r, "--allow", "relay", "--for", "1h", "--send", "/sim_cmd"); assert v["_rc"] == 10, v["summary"]
c.on(f"cat > /tmp/o.py <<'X'\n{SEND}\nX")
with cf.ThreadPoolExecutor(1) as ex:
    f = ex.submit(c.ll, "ros", "exec", r.short, "--", "python3", "/tmp/o.py"); time.sleep(6); p = c.on("pgrep -f '^python3 -c .*_lablink_relay_' | head -1").stdout.strip(); c.on(f"kill -STOP {p}"); time.sleep(5); c.on(f"kill -CONT {p}"); f.result()
time.sleep(6); rows = [l.split() for l in r.on("cat /tmp/sink.log").stdout.splitlines()]; age = [float(b) - float(a) for _, a, b in rows]; st = (c.ros("status", r.short)["connections"] or [{}])[0]["relay"]
old = sum(a > 1.2 for a in age); n = [int(x[0]) for x in rows]; ok = not old and len(n) == len(set(n)) and n == sorted(n) and st["commands_lost"] >= 0.8 * (240 - len(n))
print(f"{'ok  ' if ok else 'FAIL'} 240 commands, {len(n)} carried out, {old} of them more than 1.2 s old (oldest {max(age):.2f} s), LabLink reports {st['commands_lost']} lost, restarts {st['restarts']}"); clean(); sys.exit(not ok)
