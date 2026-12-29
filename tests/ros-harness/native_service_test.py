#!/usr/bin/env python3
"""Services by relay against a hostile or broken other end: what is not
permitted is not there, nothing runs twice or late, and no input crashes it.
Run in a ROS environment with std_srvs: LABLINK_RELAY_BIN=... native_service_test.py"""
import json, os, random, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_protocol_test as N  # noqa: E402
from native_protocol_test import HELLO, MAGIC, PING, frame  # noqa: E402

SVC_OFFER, SVC_GONE, SVC_PART, SVC_DONE, SVC_CALL, SVC_REPLY = range(14, 20)
SETBOOL = "std_srvs/srv/SetBool"; TRUE = b"\0\1\0\0\1"; bad = 0
clock = lambda: time.clock_gettime(time.CLOCK_BOOTTIME)


def ok(what, cond, detail=""):
    global bad; bad += not cond
    print("ok   " if cond else "FAIL ", what, "" if cond else str(detail)[:400], flush=True)


class End:
    def __init__(self, side, domain, **cfg):
        self.p = N.spawn_native(dict(dict(side=side, hex="%08x" % random.getrandbits(32), send=[], call=["/arm"], dead_s=30), **cfg), domain); self.frames = []; self.err = b""
        N.read_until_magic(self.p.stdout); threading.Thread(target=self.read, daemon=True).start(); threading.Thread(target=self.errs, daemon=True).start()
        self.raw(MAGIC + frame(HELLO, b'{"caps":["chunk"]}') + frame(PING, struct.pack("<d", clock())))

    def read(self):
        try:
            while True:
                n, k = struct.unpack("<IB", self.p.stdout.read(5)); self.frames.append((k, self.p.stdout.read(n) if n else b""))
        except Exception: pass

    def errs(self):
        for l in self.p.stderr: self.err = (self.err + l)[-4000:]

    def raw(self, b):
        try: self.p.stdin.write(b); self.p.stdin.flush(); return True
        except OSError: return False

    def offer(self, *a): self.raw(frame(SVC_OFFER, json.dumps(list(a)).encode()))
    def part(self, mid, kind, last, total, b): return self.raw(frame(SVC_PART, struct.pack("<IBBI", mid, kind, last, total) + b))

    def call(self, mid, svc, number, body, age=0.0):
        b = struct.pack("<IdQ", svc, clock() - age, number) + body; self.part(mid, SVC_CALL, 1, len(b), b)

    def done(self, number, s=3):
        end = time.time() + s
        while time.time() < end:
            for k, b in list(self.frames):
                if k == SVC_DONE and struct.unpack("<QB", b)[0] == number: return struct.unpack("<QB", b)[1]
            time.sleep(0.05)

    def alive(self): return self.p.poll() is None
    def end(self): self.p.kill(); self.p.wait()


def ros(domain, *a, t=15):
    e = dict(os.environ, ROS_DOMAIN_ID=str(domain), RMW_IMPLEMENTATION="rmw_cyclonedds_cpp", ROS_LOCALHOST_ONLY="1")
    return subprocess.run(["timeout", str(t), "ros2", *a], env=e, capture_output=True, text=True).stdout


SERVER = """
import rclpy, sys
from std_srvs.srv import SetBool
rclpy.init(); n = rclpy.create_node("srv")
def f(q, r): print("RAN", q.data, flush=True); r.success = True; return r
for s in ("/arm", "/shutdown"): n.create_service(SetBool, s, f)
rclpy.spin(n)
"""


def here(d):
    e = End("here", d)
    e.offer(1, "/shutdown", SETBOOL, "", ""); e.offer(2, "/arm", "std_msgs/msg/String", ""); e.offer(3, "/arm;id", SETBOOL, ""); e.offer(4, "/arm", "../../x/srv/Y", ""); e.offer("x", "/arm", SETBOOL, ""); e.offer(5); e.raw(frame(SVC_OFFER, b"{nonsense"))
    e.offer(6, "/arm", SETBOOL, "0" * 32); time.sleep(1.5)
    l = ros(d, "service", "list", "--no-daemon", "--spin-time", "3"); ok("not permitted, malformed or laid out differently: no service here", "/arm" not in l and "/shutdown" not in l and e.alive(), l)
    for i in range(7, 400): e.offer(i, "/arm", SETBOOL, "")
    time.sleep(1); l = ros(d, "service", "list", "--no-daemon", "--spin-time", "3"); ok("offered 400 times: there once", l.split().count("/arm") == 1 and e.alive(), l)
    e2 = End("here", d + 40); env = dict(os.environ, ROS_DOMAIN_ID=str(d + 40), RMW_IMPLEMENTATION="rmw_cyclonedds_cpp", ROS_LOCALHOST_ONLY="1")
    own = subprocess.Popen([sys.executable, "-c", SERVER], env=env, stdout=subprocess.DEVNULL); time.sleep(3); e2.offer(1, "/arm", SETBOOL, ""); time.sleep(2); own.kill(); own.wait()
    end = time.time() + 25; one = lambda: ros(d + 40, "service", "list", "--no-daemon", "--spin-time", "2")
    while time.time() < end and "/arm" not in one(): pass
    ok("the name was taken here for a while: offered once it is free", "/arm" in one()); e2.end()
    b = struct.pack("<IdQ", 7, clock(), 99) + TRUE; e.part(1, SVC_REPLY, 1, len(b), b); time.sleep(0.5); ok("an answer nobody waits for is ignored", e.alive(), e.err)
    for i in range(3000): e.part(1000 + i, SVC_REPLY, 0, 30 << 20, bytes(16384))
    time.sleep(1); rss = int(next(x for x in open(f"/proc/{e.p.pid}/status") if x.startswith("VmRSS")).split()[1]) / 1024 if e.alive() else -1
    ok("50 MB of answers never finished: memory stays bounded", 0 < rss < 260, f"{rss} MB")
    e.part(9, SVC_REPLY, 0, 33 << 20, b"x"); e.p.wait(5); ok("an answer of more than 32 MB ends it with a reason", b"oversized" in e.err or e.p.returncode > 0, (e.p.returncode, e.err[-200:])); e.end()
    e = End("here", d); e.part(1, SVC_REPLY, 0, 1 << 20, bytes(20000)); e.p.wait(5); ok("a piece that is too large ends it", e.p.returncode is not None and e.p.returncode >= 0, e.p.returncode); e.end()


def robot(d):
    env = dict(os.environ, ROS_DOMAIN_ID=str(d), RMW_IMPLEMENTATION="rmw_cyclonedds_cpp", ROS_LOCALHOST_ONLY="1")
    log = tempfile.TemporaryFile("w+"); srv = subprocess.Popen([sys.executable, "-c", SERVER], env=env, stdout=log)
    ran = lambda: (log.seek(0), log.read().count("RAN"))[1]
    try:
        e = End("robot", d); end = time.time() + 15; offers = []
        while time.time() < end and not offers: offers = [json.loads(b) for k, b in e.frames if k == SVC_OFFER]; time.sleep(0.1)
        ok("only the permitted service is offered", [o[1] for o in offers] == ["/arm"], offers); i = offers[0][0]
        e.call(1, i, 10, TRUE); ok("a proper call runs", e.done(10) == 1 and (time.sleep(0.5), ran())[1] == 1, ran())
        e.call(2, i, 10, TRUE); e.call(3, i, 9, TRUE); time.sleep(1); ok("the same call again, or an earlier one: never", ran() == 1, ran())
        e.call(4, i, 11, TRUE, age=3); ok("one from 3 s ago is refused", e.done(11) == 0 and ran() == 1, ran())
        e.call(5, i + 77, 12, TRUE); ok("a service that was not offered: refused", e.done(12) == 0 and ran() == 1, ran())
        e.call(6, i, 13, b"\0\1"); ok("a request that is none: refused", e.done(13) == 0 and ran() == 1, ran())
        r = random.Random(5)
        for k in range(4000):
            n = r.randrange(0, 200); e.raw(frame(r.choice([SVC_OFFER, SVC_GONE, SVC_PART, SVC_DONE]), r.randbytes(n)))
        for k in range(500): b = struct.pack("<IdQ", i, clock(), 1000 + k) + r.randbytes(r.randrange(0, 40)); e.part(50000 + k, r.choice([SVC_CALL, SVC_REPLY, 77]), 1, len(b), b)
        time.sleep(2); c = e.p.poll(); ok("random input: it goes on or ends by itself, never a crash", c is None or c >= 0, (c, e.err[-300:]))
        if c is None: e.call(7, i, 999999, TRUE); ok("and still serves", e.done(999999) == 1)
        e.end()
    finally: srv.kill(); srv.wait()


d = 60 + os.getpid() % 30; here(d); robot(d + 1); sys.exit(bool(bad))
