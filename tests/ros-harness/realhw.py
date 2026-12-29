#!/usr/bin/env python3
"""ROS Connect between this computer and one real, shared machine that is
reachable only over a userspace tailnet (SSH works, no IP route).

Isolation: LabLink runs from --bin with its own config, state and socket, as
a transient systemd user service with the packaged unit's limits; the
installed LabLink is only used to manage the test node. On the remote machine
one test node runs in --workspace, on an unused ROS domain and limited to
that machine; nothing is installed or configured there and sudo is never
used. The path is interrupted in a forwarder container here.

  realhw.py up|down|run --bin DIR --target INSTALLED_LABLINK_NAME --host TAILNET_HOST \\
      --user USER --pin SHA256:... --workspace DIR --out DIR [--only NAME,...]
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run import sh  # noqa: E402

FWD, NET, UNIT, IP = "llqual-forward", "llqual", "lablinkd-qual", "10.215.0.3"
FAST, CYC = "rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"


class Real:
    def __init__(self, a):
        self.a = a
        self.out = Path(a.out); self.out.mkdir(parents=True, exist_ok=True)
        self.dir = self.out / "sandbox"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("ROS_", "RMW_", "CYCLONE", "LABLINK", "AMENT", "FASTDDS", "FASTRTPS"))}
        self.sb = {"LABLINK_CONFIG": str(self.dir / "config.yaml"), "LABLINK_STATE_DIR": str(self.dir / "state"),
                   "LABLINK_SOCKET": str(self.dir / "run/d.sock")}
        self.rows, self.t0 = [], time.time()
        self.domain = 126

    # ---- machines
    def remote(self, cmd, timeout=60, check=True):
        r = subprocess.run(["/usr/bin/lablink", "exec", "--timeout", str(timeout), self.a.target, cmd],
                           capture_output=True, text=True, env=self.env, stdin=subprocess.DEVNULL)
        if check and r.returncode:
            raise RuntimeError(f"remote rc {r.returncode}: {r.stdout[-300:]}{r.stderr[-300:]}")
        return r.stdout

    def ll(self, *args, timeout=300):
        return subprocess.run([f"{self.a.bin}/lablink", *args], capture_output=True, text=True,
                              env={**self.env, **self.sb}, timeout=timeout, stdin=subprocess.DEVNULL)

    def ros(self, *args):
        t = time.time(); r = self.ll("ros", *args, "--json")
        try:
            v = json.loads(r.stdout)
        except ValueError:
            raise RuntimeError(f"{args}: rc {r.returncode} {r.stdout[-300:]} {r.stderr[-600:]}")
        v["_rc"], v["_s"], v["_err"] = r.returncode, round(time.time() - t, 2), r.stderr[-400:]
        return v

    def status(self):
        v = self.ros("status", "robot")
        return v["_rc"], v["connections"][0]

    def up(self):
        self.down()
        for d in ("state", "run"):
            (self.dir / d).mkdir(parents=True, mode=0o700)
        os.chmod(self.dir, 0o700)
        sh("docker", "network", "create", "--subnet", "10.215.0.0/24", NET)
        self.forwarder()
        (self.dir / "config.yaml").write_text(f"""sites:
  - id: lab
    name: Lab
    networks: [{{name: fwd, cidr: 10.215.0.0/24, active_scan: false}}]
    devices:
      - {{name: robot, usernames: [{self.a.user}], expected_ips: ["{IP}"], host_key_fingerprints: ["{self.a.pin}"]}}
""")
        os.chmod(self.dir / "config.yaml", 0o600)
        self.daemon()
        for _ in range(60):
            if self.ll("status", "robot").returncode == 0:
                return
            time.sleep(0.5)
        raise RuntimeError(self.ll("status", "robot", "--json").stdout[-800:])

    def forwarder(self):
        sh("docker", "run", "-d", "--rm", "--init", "--name", FWD, "--network", NET, "--ip", IP,
           "-v", "/usr/bin/tailscale:/usr/bin/tailscale:ro", "-v", f"{self.a.sock}:/ts.sock",
           "-v", f"{HERE}:/h:ro", "--entrypoint", "python3", "lablink-ros-harness:jazzy", "/h/forward.py",
           "/ts.sock", self.a.host, "22")
        for _ in range(40):  # an SSH banner, all the way from the machine
            if sh("bash", "-c", f"timeout 3 bash -c 'exec 3<>/dev/tcp/{IP}/22; head -c 4 <&3'", check=False).stdout == "SSH-":
                return
            time.sleep(0.25)
        raise RuntimeError("the forwarder does not reach the machine")

    def daemon(self):
        # The packaged unit's own limits.
        sh("systemd-run", "--user", "--collect", f"--unit={UNIT}", "-p", "NoNewPrivileges=yes", "-p", "TasksMax=128",
           "-p", "TimeoutStopSec=15s", *[f"--setenv={k}={v}" for k, v in self.sb.items()],
           "--setenv=LABLINK_LOG=info", f"{self.a.bin}/lablinkd", "--no-mdns", "--no-color")

    def down(self):
        sh("systemctl", "--user", "stop", UNIT, check=False)
        sh("docker", "rm", "-f", FWD, check=False)
        sh("docker", "network", "rm", NET, check=False)
        subprocess.run(["rm", "-rf", str(self.dir)])

    # ---- the test node on the shared machine
    def push_node(self):
        src = (HERE / "node.py").read_text()
        self.remote(f"mkdir -p {self.a.workspace} && cat > {self.a.workspace}/node.py <<'LLEOF'\n{src}\nLLEOF")

    def node(self, rmw=FAST, domain=None):
        """(Re)start our own node, by its own pid file. Returns the pid."""
        self.domain = domain or self.domain
        w = self.a.workspace
        self.stop_node()
        self.remote(f"""cd {w} || exit 1; rm -f node.log
( . /opt/ros/jazzy/setup.bash; export PYTHONDONTWRITEBYTECODE=1 ROS_LOG_DIR={w}/log \
ROS_DOMAIN_ID={self.domain} RMW_IMPLEMENTATION={rmw} ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST; \
exec setsid nice -n 10 python3 node.py --ros-args -r __node:=robot_talker ) > node.log 2>&1 < /dev/null &
sleep 2""")
        return self.pid()

    def pid(self):
        return self.remote(f"pgrep -u $(id -u) -f '^python3 node.py --ros-args -r __node:=robot_talker'", check=False).strip()

    def stop_node(self):
        self.remote("pkill -u $(id -u) -f '^python3 node.py --ros-args -r __node:=robot_talker'; sleep 0.5; true")

    # ---- evidence
    def ok(self, what, cond, detail=""):
        self.rows.append(dict(t=round(time.time() - self.t0, 1), check=what, ok=bool(cond), detail=str(detail)[:1500]))
        print(f"{'ok  ' if cond else 'FAIL'} {what}{'' if cond else ': ' + str(detail)[:900]}", flush=True)
        return bool(cond)

    def note(self, what, **v):
        self.rows.append(dict(t=round(time.time() - self.t0, 1), measure=what, **v)); print("     ", what, v, flush=True)

    def receive(self, n=20, limit=30):
        """Real messages of the robot's own topic, by ros2 itself."""
        t = time.time()
        r = self.ll("ros", "exec", "robot", "--", "bash", "-c",
                    f"timeout {limit} ros2 topic echo --no-daemon /chatter std_msgs/msg/String | grep -m {n} -c 'data: hi'")
        return (int(r.stdout.strip() or 0) if r.stdout.strip().isdigit() else 0), round(time.time() - t, 1), r.stderr[-200:]

    def send(self, n=10):
        tag = f"q{time.time_ns()}"
        self.ll("ros", "exec", "robot", "--", "timeout", "30", "ros2", "topic", "pub", "-w", "1", "-t", str(n), "-r", "5",
                "/from_ws", "std_msgs/msg/String", "{data: " + tag + "}")
        time.sleep(1)
        return int(self.remote(f"grep -c {tag} {self.a.workspace}/node.log; true").strip() or 0)

    def both_ways(self, label):
        got, s, e = self.receive()
        sent = self.send()
        self.ok(f"{label}: robot -> here, 20 messages of its own topic", got == 20, (got, s, e))
        self.ok(f"{label}: here -> robot, 10 of 10 messages", sent == 10, sent)

    def wait(self, pred, limit):
        t = time.time()
        while time.time() - t < limit:
            rc, c = self.status()
            if pred(rc, c):
                return round(time.time() - t, 1), c
            time.sleep(0.25)
        return None, c

    def props(self):
        o = sh("systemctl", "--user", "show", UNIT, "-p", "TasksCurrent,TasksMax,MemoryCurrent,MemoryPeak,CPUUsageNSec,NoNewPrivileges,NRestarts,ActiveState").stdout
        return dict(l.split("=", 1) for l in o.split())


def main():
    p = argparse.ArgumentParser(); p.add_argument("cmd")
    for f in ("bin", "target", "host", "user", "pin", "workspace", "out"):
        p.add_argument("--" + f, required=True)
    p.add_argument("--sock", required=True); p.add_argument("--only")
    a = p.parse_args(); r = Real(a)
    if a.cmd == "up":
        r.up(); r.push_node(); print("node pid", r.node())
    elif a.cmd == "down":
        r.stop_node(); r.down()
    elif a.cmd == "run":
        import qualify
        sys.exit(qualify.run(r, a.only.split(",") if a.only else None))


if __name__ == "__main__":
    main()
