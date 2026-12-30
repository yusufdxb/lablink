#!/usr/bin/env python3
"""Computers ROS data comes from that are not "a robot with ROS in /opt/ros and
its nodes under my account": containers, source builds, workstations a robot is
connected to, system services, several domains, bags. The criteria are in
CRITERIA.md, registered before the first run.

Simulation, like ../ros-harness/run.py, whose two computers it uses: real
OpenSSH, lablinkd, lablink and ROS 2 in containers. Data is confirmed with
`ros2` itself, not with LabLink's own test.

  tests/ros-sources/sources.py [--build] --bin DIR [--jobs N] [--json FILE] [scenario ...]
"""
import argparse, concurrent.futures as cf, fcntl, json, shutil, subprocess, sys, time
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

    def __init__(self, name, idx, inner=None, docker_access=True, deep=False, host_net=True, far_net=2, **kw):
        super().__init__(name, idx, **kw)
        self.sub, self.sub2 = f"10.215.{idx}", f"10.216.{idx}"
        self.inner, self.access, self.deep, self.host_net = inner, docker_access, deep, host_net
        self.far_net = far_net
        self.box, self.far = f"{self.rb}-box", f"{self.rb}-far"

    def extra(self, container):
        return ["-v", f"{HERE}:/t:ro"] + self.engine(container)

    def engine(self, container):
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
            sh("docker", "run", "-d", "--rm", "--init", "--name", self.far, "--network", self.net2 if self.far_net == 2 else self.net, "--ip", f"{self.sub2 if self.far_net == 2 else self.sub}.9",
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
    c.ok("S3 says why, and what helps", "another computer" in v["summary"] and any(n["permission"] == "relay" for n in v["needs"]), short(v))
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
def another_robot_beside(w, c):
    """S6, after a real run in which it happened: a second ROS system starts on
    the source and has more nodes. The connection stays with its robot, also in
    the daemon's own checks, and commands are never sent on a guess."""
    other = w.domain + 100 if w.domain < 130 else w.domain - 50
    dom = lambda v: (v.get("ends") or {}).get("domain")
    w.node(D(w)); v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws"); c.ok("connected to the only one", dom(v) == w.domain and v["state"] == "limited", short(v))
    for i in range(3): w.node(f"ROS_DOMAIN_ID={other}", name=f"other_{i}")
    v = w.ros("check", "robot"); c.ok("a check stays", dom(v) == w.domain and v["state"] == "limited", short(v))
    v = w.ros("connect", "robot"); c.ok("connecting again stays", dom(v) == w.domain and v["state"] == "limited", short(v))
    w.on(w.rb, "pkill -f __node:=robot_talker"); w.on(w.ws, "pkill -f '[_]lablink_relay_'", check=False); time.sleep(12)
    st = w.ros("status", "robot")["connections"][0]; c.ok("its robot gone, the daemon does not take the other", (st.get("ends") or {}).get("domain") == w.domain, st.get("ends"))
    w.on(w.ws, "/ll/lablink ros exec robot -- timeout 6 ros2 topic pub -r 5 /from_ws std_msgs/msg/String '{data: wrong}' >/dev/null 2>&1", check=False)
    c.ok("R3 the other robot got nothing", "wrong" not in w.on(w.rb, "cat /tmp/other_*.log", check=False).stdout)
    w.ros("disconnect", "robot"); w.node(D(w))
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws")
    c.ok("commands and two systems: asks which", v["state"] == "action-required" and str(w.domain) in v["summary"] and str(other) in v["summary"], short(v))
    v = w.ros("connect", "robot", "--allow", "relay", "--domain", str(w.domain)); c.ok("chosen: connected", dom(v) == w.domain and v["state"] == "limited", short(v)); c.works(w)


GOT = lambda w, n: "wrong" in w.on(w.rb, f"cat /tmp/{n}*.log", check=False).stdout


def send(w, word="wrong"):
    w.on(w.ws, f"/ll/lablink ros exec robot -- timeout 6 ros2 topic pub -r 5 /from_ws std_msgs/msg/String '{{data: {word}}}' >/dev/null 2>&1", check=False)


@scenario()
def commands_stay_when_the_choice_changes(w, c):
    """Review, 1 and 3: what is permitted together with another domain never
    reaches the robot from before; and after its robot is gone, connecting by
    hand does not take the one that is there."""
    other = w.domain + 100 if w.domain < 130 else w.domain - 50; dom = lambda v: (v.get("ends") or {}).get("domain")
    w.node(D(w)); v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay"); c.ok("connected, only receiving", v["state"] == "limited", short(v))
    # The domain that is chosen now has nobody in it, and that robot is gone before the connect ends.
    seen = lambda: w.on(w.rb, "pgrep -af '[_]lablink_relay_' | grep -c from_ws", check=False).stdout.strip()
    w.on(w.ws, f"/ll/lablink ros connect robot --domain {other} --send /from_ws --topic /none >/tmp/c.log 2>&1", detach=True); hits = 0
    for _ in range(60): hits += w.domain == dom(w.ros("status", "robot")["connections"][0]) and seen() not in ("", "0") and f"ROS_DOMAIN_ID={w.domain}" in w.on(w.rb, "for p in $(pgrep -f '[_]lablink_relay_'); do tr '\\0' '\\n' < /proc/$p/environ | grep ROS_DOMAIN_ID; done", check=False).stdout; time.sleep(0.2)
    c.ok("the robot from before is never offered the new topic", hits == 0, hits)
    send(w); c.ok("and got nothing", not GOT(w, "robot_talker"))
    r = w.ll("ros", "rollback", "robot", check=False); c.ok("a rollback does not take them back to it", r.returncode != 0, r.stdout + r.stderr)
    w.on(w.ws, "/ll/lablink ros connect robot --allow relay --domain auto >/tmp/c2.log 2>&1", check=False); send(w); c.ok("nor does --domain auto", not GOT(w, "robot_talker"), w.on(w.ws, "head -c 600 /tmp/c2.log").stdout)
    w.ros("disconnect", "robot"); v = w.ros("connect", "robot", "--mode", "dds"); c.ok("by DDS, only this robot there", v["state"] == "connected", short(v)); w.on(w.rb, "pkill -f '[_]_node:=robot_talker'"); w.node(f"ROS_DOMAIN_ID={other}", name="late")
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws"); send(w); c.ok("commands added when its robot is gone and another runs", dom(v) in (None, w.domain) and not GOT(w, "late"), short(v)); w.on(w.rb, "pkill -f '[_]_node:=late'"); w.node(D(w))
    w.ros("disconnect", "robot"); v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws", "--domain", str(w.domain)); c.ok("connected with commands", dom(v) == w.domain, short(v))
    w.ros("connect", "robot", "--domain", "auto"); w.on(w.rb, "pkill -f __node:=robot_talker"); w.ll("ros", "policy", "robot", "--allow", "none"); time.sleep(4)
    w.node(f"ROS_DOMAIN_ID={other}", name="other"); v = w.ros("connect", "robot", "--allow", "relay")
    c.ok("by hand, its robot gone: not the other one", dom(v) in (None, w.domain), short(v)); send(w); c.ok("the other robot got nothing", not GOT(w, "other"))


@scenario(robot="humble", inner="humble", host_net=False, second_net=True)
def commands_stay_in_their_container(w, c):
    """Review, 2: the robot runs in a container; then ROS runs on the computer, too"""
    w.boxed(D(w)); v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws")
    c.ok("connected to the container", v["state"] == "limited" and w.hears()[0], short(v))
    # Only on that computer: a container on a bridge and its host hear each other otherwise, by DDS and without LabLink.
    for i in range(2): w.node(D(w, extra="ROS_LOCALHOST_ONLY=1"), name=f"other_{i}")
    v = w.ros("check", "robot"); c.ok("a check stays inside", v["state"] == "limited", short(v))
    w.on(w.ws, "pkill -f '[_]lablink_relay_'", check=False); time.sleep(10); v = w.ros("connect", "robot"); c.ok("connecting again, too", v["state"] == "limited", short(v))
    send(w); c.ok("the computer's own nodes got nothing", not GOT(w, "other")); c.ok("the container's did", "wrong" in w.on(w.box, "cat /tmp/robot_talker.log", root=True).stdout)
    w.ros("disconnect", "robot"); v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws")
    c.ok("both there, nothing chosen: asks", v["state"] == "action-required" and "--container" in v["summary"], short(v))
    v = w.ros("connect", "robot", "--allow", "relay", "--container", "none"); c.ok("without a domain: asks, a program there cannot be read", v["state"] == "action-required" and "domain" in v["summary"], short(v))
    v = w.ros("connect", "robot", "--allow", "relay", "--container", "none", "--domain", str(w.domain)); c.ok("the computer's own can be chosen", v["state"] == "limited", short(v))


@scenario(robot="humble", inner="humble", host_net=False, second_net=True)
def commands_do_not_slip_into_a_container(w, c):
    """Review, S1 and S4: DDS to the computer; its nodes end, a container with the
    same domain runs; and a container is named whose domain is another one"""
    w.node(D(w, extra="ROS_AUTOMATIC_DISCOVERY_RANGE=SUBNET")); v = w.ros("connect", "robot", "--mode", "dds"); c.ok("DDS to the computer's own nodes", v["state"] == "connected", short(v))
    w.on(w.rb, "pkill -f '[_]_node:=robot_talker'"); time.sleep(1); w.boxed(D(w), name="inside")
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws"); c.ok("asks before it goes into the container", v["state"] == "action-required" and "container" in v["summary"], short(v))
    send(w); c.ok("the container got nothing", "wrong" not in w.on(w.box, "cat /tmp/inside.log", root=True).stdout)
    v = w.ros("connect", "robot", "--allow", "relay", "--container", w.box, "--domain", str(w.domain + 1)); c.ok("a domain that container does not use: asks", v["state"] == "action-required", short(v))
    v = w.ros("connect", "robot", "--allow", "relay", "--container", w.box, "--domain", str(w.domain)); c.ok("another system without naming the topic for it: asks", v["state"] == "action-required" and "permitted for" in v["summary"], short(v))
    v = w.ros("connect", "robot", "--allow", "relay", "--container", w.box, "--domain", str(w.domain), "--send", "/from_ws"); c.ok("both named: connected", v["state"] == "limited", short(v))


@scenario(robot="none", inner="humble", second_net=True, host_net=False)
def uncertain_is_not_forwarded(w, c):
    """Final review, 1.1 and 1.4: containers whose programs do not look like nodes,
    or that cannot be looked into; and another computer under the same name"""
    # Like `python3 node.py` or `ros2 run`: no --ros-args.
    w.on(w.box, f"exec env {D(w)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /h/node.py >/tmp/plain.log 2>&1'", root=True, detach=True)
    two = f"{w.rb}-two"; sh("docker", "rm", "-f", two, check=False)
    sh("docker", "run", "-d", "--rm", "--init", "--name", two, "--label", f"llsrc={w.rb}", "--network", w.net2, "-v", f"{base.HERE}:/h:ro", "lablink-ros-harness:humble", "bash", "-c", f". /opt/ros/humble/setup.bash; ROS_DOMAIN_ID={w.domain} exec python3 /h/node.py > /tmp/two.log 2>&1"); time.sleep(3)
    got = lambda c, f: "wrong" in w.on(c, f"cat /tmp/{f}.log", root=True, check=False).stdout
    try:
        v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws"); c.ok("two containers, neither looks like a robot: asks", v["state"] == "action-required", short(v))
        send(w); c.ok("nothing was sent to either", not got(w.box, "plain") and not got(two, "two"))
        v = w.ros("connect", "robot", "--allow", "relay", "--container", w.box, "--domain", str(w.domain)); c.ok("named: connected", v["state"] == "limited", short(v))
        # The computer is replaced: same name and address, another key, trusted again by its owner.
        w.on(w.rb, "rm /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; pkill -x sshd; sleep 0.5; /usr/sbin/sshd", root=True, check=False)
        fp = w.on(w.rb, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]; w.config(f"{w.sub}.3", fp); w.on(w.ws, "pkill lablinkd; while pgrep -x lablinkd >/dev/null; do sleep 0.2; done; rm -f ~/.local/state/lablink/known_hosts", check=False); w.daemon(); time.sleep(75)  # the daemon repairs by itself meanwhile
        send(w); c.ok("the computer that took the name gets nothing", not got(w.box, "plain"), w.on(w.box, "cat /tmp/plain.log", root=True).stdout[-300:])
        v = w.ros("connect", "robot", "--allow", "relay"); c.ok("connecting says that it is another computer", v["state"] == "action-required" and "host key" in v["summary"], short(v))
        v = w.ros("connect", "robot", "--allow", "relay", "--send", "/from_ws"); c.ok("the choice for the other computer is no answer", v["state"] == "action-required", short(v))
        v = w.ros("connect", "robot", "--allow", "relay", "--container", w.box, "--domain", str(w.domain), "--send", "/from_ws"); c.ok("all named again for this one: connected", v["state"] == "limited", short(v))
        send(w, "right"); c.ok("and it arrives", "right" in w.on(w.box, "cat /tmp/plain.log", root=True).stdout)
    finally: sh("docker", "rm", "-f", two, check=False)


def replay(w, c, rmw):
    """Whose data arrive: only what the robot's end can prove to be its own is
    called live; a replay here, or another computer in the domain, is not. Only
    Fast DDS lets it prove that, so with another DDS nothing is claimed."""
    proof = rmw == FAST
    w.bashrc(w.rb, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}", f"export RMW_IMPLEMENTATION={rmw}")
    kill = lambda x: w.on(x, "pkill -f '[_]_node:='", root=True, check=False)
    def look(what, live, unproven):
        v = w.ros("connect", "robot", "--mode", "dds"); f = v.get("flow") or (v.get("transport") or {}).get("flow") or {}
        c.ok(f"{what}: live {live}, not proven {unproven}", v["state"] in WORKS and (f.get("live"), f.get("unproven")) == (live, unproven), short(v) + str(f)); w.ros("disconnect", "robot")
    w.node(D(w, rmw), name="replay", who=w.ws); look("only a replay on this computer", False, not proof); kill(w.ws)
    w.on(w.far, f"exec env {D(w, rmw)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /h/node.py --ros-args -r __node:=third >/dev/null 2>&1'", detach=True); time.sleep(3)
    look("only a third computer", False, True); kill(w.far)
    w.node(D(w, rmw)); look("only the robot", proof, not proof)
    w.node(D(w, rmw), name="replay", who=w.ws); look("the robot and a replay of the same topic", False, True); kill(w.ws)
    w.no_multicast(); look("only the robot, without multicast between them", proof, not proof)


@scenario(deep=True, far_net=1)
def whose_data_cyclone(w, c):
    replay(w, c, CYC)


@scenario(deep=True, far_net=1)
def whose_data_fast(w, c):
    replay(w, c, FAST)


@scenario()
def a_profile_of_0_4_6(w, c):
    """Final review, 1.5: 0.4.6 may have moved it to another robot"""
    w.node(D(w)); w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws")
    w.on(w.ws, "pkill lablinkd; sleep 1; cd ~/.local/state/lablink/ros/lab+robot && python3 -c \"import json; p=json.load(open('profile.json')); [p.pop(k, None) for k in ('commands_for', 'commands_host', 'made_in')]; p['schema_version']=1; json.dump(p, open('profile.json', 'w'))\""); w.daemon(); time.sleep(10)
    send(w); c.ok("not forwarded until a person connects", not GOT(w, "robot_talker"))
    v = w.ros("connect", "robot"); c.ok("connecting establishes it", v["state"] == "limited", short(v)); send(w, "right")
    c.ok("then it arrives", "right" in w.on(w.rb, "cat /tmp/robot_talker.log").stdout)


@scenario()
def a_left_over_helper(w, c):
    """Review, 4: `ros2` was used once in the robot's domain; its helper stays"""
    other = w.domain + 100 if w.domain < 130 else w.domain - 50
    w.on(w.rb, f"exec env {D(w)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /h/node.py --ros-args -r __node:=robot_talker >>/tmp/svc.log 2>&1'", root=True, detach=True)
    w.on(w.rb, f". /opt/ros/humble/setup.bash; ROS_DOMAIN_ID={w.domain} ros2 daemon start"); w.node(f"ROS_DOMAIN_ID={other}", name="other")
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws")
    c.ok("both systems are named", v["state"] == "action-required" and str(w.domain) in v["summary"] and str(other) in v["summary"], short(v))
    w.on(w.rb, "pkill -f '[_]_node:=robot_talker'", root=True, check=False); time.sleep(1); v = w.ros("connect", "robot", "--allow", "relay")
    c.ok("a helper alone is no second robot", v["state"] == "limited" and (v.get("ends") or {}).get("domain") == other, short(v))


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


def called(w, env="", distro="humble"):
    """A server on the source, and what calls it carried out."""
    w.on(w.rb, f"exec env {D(w)} {env} bash -c '. /opt/ros/{distro}/setup.bash; exec python3 /t/server.py >>/tmp/server.log 2>&1'", detach=True)
    time.sleep(3)
    return lambda: w.on(w.rb, "cat /tmp/server.log", check=False).stdout


def calls(w, c, distro, env=""):
    """R2, R3, R4"""
    log = called(w, env, distro)
    ros = lambda *a, t=30: (lambda r: r.stdout + r.stderr)(w.ll("ros", "exec", "robot", "--", "timeout", str(t), "ros2", *a, check=False))
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay")
    c.ok("connected", v["state"] == "limited", short(v)); time.sleep(1)
    c.ok("R3 by default no service of the source is there", "/arm" not in ros("service", "list", "--no-daemon", "--spin-time", "3"))
    v = w.ros("connect", "robot", "--call", "/arm", "--call", "/fibonacci", "--call", "/robot_server")
    c.ok("connected with calls", v["state"] == "limited", short(v)); time.sleep(2)
    ls = ros("service", "list", "--no-daemon", "--spin-time", "3")
    c.ok("R2 the permitted one is, the other is not", "/arm" in ls and "/shutdown" not in ls, ls)
    o = ros("service", "call", "/arm", "std_srvs/srv/SetBool", "{data: true}"); c.ok("R2 a service answers", "arm True" in o and log().count("CALL True") == 1, o + log())
    o = ros("param", "get", "/robot_server", "speed"); c.ok("R2 a parameter is read", "5" in o, o)
    o = ros("param", "set", "/robot_server", "speed", "7"); o2 = ros("param", "get", "/robot_server", "speed"); c.ok("R2 and set", "7" in o2, o + o2)
    o = ros("action", "send_goal", "--feedback", "/fibonacci", "example_interfaces/action/Fibonacci", "{order: 5}")
    c.ok("R2 a goal: feedback and result", "Feedback" in o and "SUCCEEDED" in o and "8" in o.split("Result")[-1] and log().count("GOAL 5") == 1, o[-700:] + log())
    o = w.ll("ros", "exec", "robot", "--", "timeout", "40", "python3", "/t/cancel.py", check=False)
    c.ok("R2 a client cancels its goal and hears so", "canceling 1 ended True" in o.stdout and "CANCELED" in log(), (o.stdout + o.stderr)[-500:] + log())
    ros("service", "call", "/shutdown", "std_srvs/srv/SetBool", "{data: true}", t=5); c.ok("R3 what was not named is never called", "FORBIDDEN" not in log(), log())
    # The path stands still for 4 s while a program calls: too old, and refused.
    n = log().count("CALL True")
    w.block(w.rb, "-I INPUT -p tcp --dport 22 -j DROP"); t = time.time()
    w.on(w.ws, "/ll/lablink ros exec robot -- timeout 9 ros2 service call /arm std_srvs/srv/SetBool '{data: true}' >/tmp/late.log 2>&1", detach=True)
    time.sleep(5); w.block(w.rb, "-D INPUT -p tcp --dport 22 -j DROP"); time.sleep(9)
    c.ok("R4 a call from before the path came back is not carried out", log().count("CALL True") == n, log())
    # The session is killed while a call is under way: never sent again.
    time.sleep(3); n = log().count("GOAL 9")
    w.on(w.ws, "/ll/lablink ros exec robot -- timeout 12 ros2 action send_goal /fibonacci example_interfaces/action/Fibonacci '{order: 9}' >/tmp/cut.log 2>&1", detach=True)
    for _ in range(80):
        if log().count("GOAL 9") > n: break
        time.sleep(0.1)
    w.on(w.ws, "pkill -f '[s]sh .*lablink'", check=False); time.sleep(9)
    c.ok("R4 a goal under way when the session broke is there once", log().count("GOAL 9") == n + 1, log())
    s = w.ros("status", "robot")["connections"][0]
    c.ok("R4 the refused call is reported", s["relay"]["commands_lost"] + s["relay"]["commands_unknown"] > 0, json.dumps(s["relay"])[:600])
    v = w.ros("connect", "robot", "--call", "none"); time.sleep(2)
    c.ok("withdrawn: nothing can be called", "/arm" not in ros("service", "list", "--no-daemon", "--spin-time", "3"))


@scenario()
def calls_humble(w, c):
    calls(w, c, "humble")


@scenario(ws="jazzy", robot="jazzy")
def calls_jazzy_cyclone(w, c):
    calls(w, c, "jazzy", f"RMW_IMPLEMENTATION={CYC}")


@scenario(ws="humble", robot="jazzy")
def calls_mixed(w, c):
    calls(w, c, "jazzy")


@scenario()
def calls_by_dds(w, c):
    """R1"""
    log = called(w)
    v = w.ros("connect", "robot", "--mode", "dds"); c.ok("connected by DDS", v["state"] == "connected", short(v))
    ros = lambda *a: (lambda r: r.stdout + r.stderr)(w.ll("ros", "exec", "robot", "--", "timeout", "30", "ros2", *a, check=False))
    o = ros("service", "call", "/arm", "std_srvs/srv/SetBool", "{data: true}"); c.ok("R1 service", "arm True" in o, o)
    o = ros("param", "get", "/robot_server", "speed"); c.ok("R1 parameter", "5" in o, o)
    o = ros("action", "send_goal", "--feedback", "/fibonacci", "example_interfaces/action/Fibonacci", "{order: 5}"); c.ok("R1 action", "SUCCEEDED" in o and "Feedback" in o, o[-500:])


@scenario(ws="jazzy", robot="jazzy")
def cancel_by_ctrl_c(w, c):
    """Jazzy's `ros2 action send_goal` cancels on Ctrl-C only a goal whose state it
    heard after it was told that the goal is accepted: the order counts. That is
    the criterion. The command itself then ends with an error at once, at times
    before its request has left (2 of 30), so what it achieves is only printed."""
    log = called(w, f"RMW_IMPLEMENTATION={CYC}", "jazzy"); w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--call", "/fibonacci"); time.sleep(2)
    o = w.ll("ros", "exec", "robot", "--", "timeout", "120", "python3", "/t/cancel.py", "20", check=False); c.ok("the state of every goal is known", "known 20" in o.stdout, o.stdout[-200:] + o.stderr[-300:])
    a, b = log().count("CANCELED"), log().count("GOAL 60")
    for _ in range(10):
        w.on(w.ws, "/ll/lablink ros exec robot -- timeout -k 3 -s INT 8 ros2 action send_goal /fibonacci example_interfaces/action/Fibonacci '{order: 60}' >/dev/null 2>&1", check=False); time.sleep(2)
    print("Ctrl-C by relay canceled", log().count("CANCELED") - a, "of", log().count("GOAL 60") - b, flush=True)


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
    lock = open("/tmp/llsrc.lock", "w"); fcntl.flock(lock, fcntl.LOCK_EX)  # one run at a time: they share names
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
