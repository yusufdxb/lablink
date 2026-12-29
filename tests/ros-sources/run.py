#!/usr/bin/env python3
"""Computers ROS data comes from that are not "a robot with ROS in /opt/ros and
its nodes under my account": containers, source builds, workstations a robot is
connected to, system services, several domains, bags. The criteria are in
CRITERIA.md, registered before the first run.

Simulation, like ../ros-harness/run.py, whose two computers it uses: real
OpenSSH, lablinkd, lablink and ROS 2 in containers. Data is confirmed with
`ros2` itself, not with LabLink's own test.

  tests/ros-sources/run.py [--build] --bin DIR [--jobs N] [--json FILE] [scenario ...]
"""
import argparse, concurrent.futures as cf, json, shutil, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ros-harness"))
import run as base
from run import World, Case, D, sh, FAST, CYC

base.PREFIX = "llsrc"
SCENARIOS = {}
WORKS = ("connected", "limited")


def scenario(ws="humble", robot="humble", **kw):
    def deco(f):
        SCENARIOS[f.__name__] = (f, dict(ws=ws, robot=robot, **kw))
        return f
    return deco


class Source(World):
    """`inner`: ROS runs in a container of that distribution on the source."""

    def __init__(self, name, idx, inner=None, docker_access=True, deep=False, host_net=True, **kw):
        super().__init__(name, idx, **kw)
        self.sub, self.sub2 = f"10.215.{idx}", f"10.216.{idx}"
        self.inner, self.access, self.deep, self.host_net = inner, docker_access, deep, host_net
        self.box, self.far = f"{self.rb}-box", f"{self.rb}-far"

    def extra(self, container):
        # The engine of the source's own containers (shim-docker shows no others).
        if container != self.rb or not (self.inner and self.access):
            return []
        return ["-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", f"{shutil.which('docker')}:/shim-real/docker:ro",
                "-v", f"{HERE}/shim-docker:/usr/local/bin/docker:ro"]

    def __enter__(self):
        super().__enter__()
        if self.inner:
            if self.access:
                gid = Path("/var/run/docker.sock").stat().st_gid
                self.on(self.rb, f"echo {self.rb} > /etc/shim-self; groupadd -g {gid} engine; usermod -aG engine lab", root=True)
            sh("docker", "run", "-d", "--rm", "--init", "--name", self.box, "--label", f"llsrc={self.rb}",
               "--network", f"container:{self.rb}" if self.host_net else self.net2, "--pid", f"container:{self.rb}", "--ipc", "host",
               "-v", f"{base.HERE}:/h:ro", f"lablink-ros-harness:{self.inner}", "sleep", "3600")
        if self.deep:
            sh("docker", "run", "-d", "--rm", "--init", "--name", self.far, "--network", self.net2, "--ip", f"{self.sub2}.9",
               "-v", f"{base.HERE}:/h:ro", f"lablink-ros-harness:{self.robot_distro}", "sleep", "3600")
        return self

    def boxed(self, env="", name="robot_talker", distro=None):
        """A node in the container, as root: what `docker run ros:... ros2 launch` gives."""
        self.on(self.box, f"exec env {env} bash -c '. /opt/ros/{self.inner}/setup.bash; exec python3 /h/node.py --ros-args -r __node:={name} >>/tmp/{name}.log 2>&1'", root=True, detach=True)
        time.sleep(3)

    def hears(self, topic="/chatter", want="data: hi", type_="std_msgs/msg/String", t=15):
        """`ros2` in LabLink's environment receives a message."""
        r = self.ll("ros", "exec", "robot", "--", "timeout", str(t), "ros2", "topic", "echo", "--once", "--no-daemon", topic, type_, check=False)
        return want in r.stdout, (r.stdout + r.stderr)[-400:]

    def close(self):
        for c in (self.box, self.far):
            sh("docker", "rm", "-f", c, check=False)
        super().close()


def short(v):
    return json.dumps({k: v.get(k) for k in ("state", "summary", "needs")})[:900] + " causes=" + str([c["code"] for c in v["causes"] if c["blocking"]])


def data(w, c, v, topic="/chatter", **kw):
    """The claim and the fact, each on its own."""
    got, d = w.hears(topic, **kw) if v["state"] in WORKS else (False, "")
    c.ok("H1 a claimed connection carries the source's data", v["state"] not in WORKS or got, short(v) + d)
    return got


@scenario(robot="none", inner="humble")
def container_root(w, c):
    """S1"""
    w.boxed(D(w))
    v = w.ros("connect", "robot")
    got = data(w, c, v)
    told = "container" in json.dumps(v).lower() and "docker" in json.dumps(v).lower()
    c.ok("S1 data arrives, or the container and the step are named", got or told, short(v))
    c.ok("S1 not told that ROS is missing", "no ROS 2 installation" not in json.dumps(v), short(v))
    c.ok("S1 data arrives", got, short(v))


@scenario(robot="none", inner="jazzy", ws="jazzy", host_net=False, second_net=True)
def container_own_network(w, c):
    """S1: `docker run` as most guides show it, without `--network host`"""
    w.boxed(D(w))
    v = w.ros("connect", "robot"); c.ok("DDS cannot reach it, and nothing is claimed", v["state"] == "action-required" and "network of its own" in json.dumps(v), short(v))
    v = w.ros("connect", "robot", "--mode", "auto", "--allow", "relay"); c.ok("S1 data arrives by relay", data(w, c, v), short(v))


@scenario(robot="none", inner="humble", docker_access=False)
def container_no_access(w, c):
    """S1: the account may not use the engine"""
    w.boxed(D(w)); v = w.ros("connect", "robot")
    c.ok("S1 the container and the step are named", "container" in v["summary"] and "docker" in json.dumps(v["causes"]).lower(), json.dumps(v["causes"])[:600])


@scenario()
def source_build(w, c):
    """S2: like a workspace of ROS itself in the home directory"""
    w.on(w.rb, "mkdir -p /home/lab/ros2_humble && mv /opt/ros/humble /home/lab/ros2_humble/install && rmdir /opt/ros && chown -R lab /home/lab/ros2_humble", root=True)
    w.bashrc(w.rb, "source ~/ros2_humble/install/setup.bash", f"export ROS_DOMAIN_ID={w.domain}")
    w.on(w.rb, f"exec env {D(w)} bash -c '. ~/ros2_humble/install/setup.bash; exec python3 /h/node.py --ros-args -r __node:=robot_talker >>/tmp/robot_talker.log 2>&1'", detach=True)
    time.sleep(3); c.ok("the node runs", w.pid())
    v = w.ros("connect", "robot"); c.ok("S2 DDS: data arrives", data(w, c, v), short(v))
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay"); c.ok("S2 relay: data arrives", data(w, c, v), short(v))


@scenario(second_net=True, deep=True)
def gateway(w, c):
    """S3: the robot is on the gateway's second network"""
    w.bashrc(w.rb, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}")
    w.node(D(w), who=w.far) if False else w.on(w.far, f"exec env {D(w)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /h/node.py --ros-args -r __node:=robot_talker >>/tmp/robot_talker.log 2>&1'", detach=True)
    time.sleep(3)
    seen = w.on(w.rb, f". /opt/ros/humble/setup.bash; ROS_DOMAIN_ID={w.domain} timeout 15 ros2 topic echo --once --no-daemon /chatter std_msgs/msg/String", check=False).stdout
    c.ok("the gateway itself has the data", "data: hi" in seen, seen)
    v = w.ros("connect", "robot")
    c.ok("S3 without a choice: data arrives or no connection is claimed", data(w, c, v) or v["state"] not in WORKS, short(v))
    v = w.ros("connect", "robot", "--mode", "auto", "--allow", "relay")
    c.ok("S3 automatic: data arrives", data(w, c, v), short(v))
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay")
    c.ok("S3 relay: data arrives", data(w, c, v), short(v))


@scenario()
def other_users_nodes(w, c):
    """S4: a system service in a domain only it knows"""
    w.on(w.rb, f"exec env {D(w)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /h/node.py --ros-args -r __node:=robot_talker >>/tmp/svc.log 2>&1'", root=True, detach=True)
    time.sleep(3)
    v = w.ros("connect", "robot"); got = data(w, c, v)
    c.ok("S4 data arrives", got, short(v))
    c.ok("S4 the right domain", (v.get("environment") or {}).get("domain") == w.domain, v.get("environment"))


@scenario()
def nothing_publishes(w, c):
    """S5"""
    w.bashrc(w.rb, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}")
    v = w.ros("connect", "robot"); t = json.dumps([v["summary"], [x["summary"] for x in v["causes"]]]).lower()
    c.ok("S5 says that the source publishes nothing", any(k in t for k in ("no topics", "nothing publish", "publishes nothing", "no nodes", "no running")), v["summary"] + str([x["summary"] for x in v["causes"]]))


@scenario()
def two_domains(w, c):
    """S6"""
    other = w.domain + 100 if w.domain < 130 else w.domain - 50
    w.node(D(w)); w.node(f"ROS_DOMAIN_ID={other}", name="second"); w.node(f"ROS_DOMAIN_ID={other}", name="third")
    v = w.ros("connect", "robot"); t = json.dumps(v)
    c.ok("S6 both domains are named", str(w.domain) in t and str(other) in t, short(v))
    v = w.ros("connect", "robot", "--domain", str(w.domain))
    c.ok("S6 the user can choose", (v.get("environment") or {}).get("domain") == w.domain, short(v))
    data(w, c, v)


@scenario()
def bag(w, c):
    """S7"""
    w.node(D(w)); e = f". /opt/ros/humble/setup.bash; export ROS_DOMAIN_ID={w.domain}; cd /tmp"
    w.on(w.rb, f"{e}; timeout -s INT 8 ros2 bag record -o b /chatter", check=False); w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(1)
    w.on(w.rb, f"{e}; exec ros2 bag play -l b >/tmp/play.log 2>&1", detach=True); time.sleep(4)
    v = w.ros("connect", "robot"); c.ok("S7 data arrives", data(w, c, v), short(v) + w.on(w.rb, "tail -3 /tmp/play.log").stdout)


@scenario(ws="humble", robot="jazzy")
def other_distro_relay(w, c):
    """A Humble laptop without Docker, a Jazzy source: the commonest mixture"""
    w.node(D(w))
    v = w.ros("connect", "robot", "--mode", "auto", "--allow", "relay")
    c.ok("data arrives without installing anything", data(w, c, v), short(v))


@scenario(ws="jazzy", robot="humble")
def other_distro_relay_jazzy(w, c):
    w.node(D(w))
    v = w.ros("connect", "robot", "--mode", "auto", "--allow", "relay")
    c.ok("data arrives without installing anything", data(w, c, v), short(v))


def run_one(name, idx, bins):
    f, kw = SCENARIOS[name]
    c, t = Case(), time.time()
    try:
        with Source(name.replace("_", "-"), idx, bins=bins, **kw) as w:
            f(w, c)
    except Exception as e:
        import traceback; traceback.print_exc()
        c.ok("scenario ran", False, f"{type(e).__name__}: {e}")
    return name, c.rows, time.time() - t


def main():
    a = argparse.ArgumentParser()
    a.add_argument("scenarios", nargs="*"); a.add_argument("--build", action="store_true")
    a.add_argument("--bin", required=True); a.add_argument("--jobs", type=int, default=4); a.add_argument("--json"); a.add_argument("--list", action="store_true")
    a = a.parse_args()
    if a.build:
        sh("docker", "build", "-q", "-f", str(HERE / "Dockerfile.none"), "-t", "lablink-ros-harness:none", str(HERE), timeout=1800)
    order = list(SCENARIOS); names = a.scenarios or order; bad = 0; out = {}
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for f in cf.as_completed([ex.submit(run_one, n, order.index(n) + 1, a.bin) for n in names]):
            n, rows, dt = f.result(); fails = [r for r in rows if not r[1]]; bad += bool(fails)
            out[n] = {"passed": not fails, "seconds": round(dt, 1), "checks": rows}
            print(f"{'PASS' if not fails else 'FAIL'}  {n}  ({len(rows) - len(fails)}/{len(rows)}, {dt:.0f} s)", flush=True)
            for w, _, d in fails: print(f"      {w}: {d}", flush=True)
    print(f"{len(names) - bad}/{len(names)} scenarios passed")
    if a.json: Path(a.json).write_text(json.dumps(out, indent=1))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
