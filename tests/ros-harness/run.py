#!/usr/bin/env python3
"""ROS Connect end to end, simulated: a workstation and a robot, each a
container with a real ROS 2, on Docker networks of their own. The workstation
runs the real lablinkd and lablink; it reaches the robot over real OpenSSH
with a pinned host key. Each scenario reproduces one failure, checks that it
is diagnosed, that `connect` reaches the expected state, that messages really
flow (tested with ros2 itself, not with LabLink's probe), and that the
robot's node was never restarted.

This is simulation: no radio, no robot. Needs Docker, the images built from
the Dockerfile here (`--build`) and target/{debug,release} binaries.

  tests/ros-harness/run.py [--build] [--bin DIR] [--jobs N] [--json FILE] [scenario ...]
"""
import argparse
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREFIX = "llros"
FAST, CYC = "rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"


def sh(*a, check=True, timeout=180, stdin=None):
    r = subprocess.run(a, capture_output=True, text=True, timeout=timeout, input=stdin)
    if check and r.returncode:
        raise RuntimeError(f"{a[:6]}: rc {r.returncode}: {r.stdout[-800:]}{r.stderr[-800:]}")
    return r


class World:
    """One workstation and one robot on a network only they use."""

    def __init__(self, name, idx, ws="humble", robot="humble", bins=None, second_net=False,
                 subnets=("lab", "lab")):
        self.name, self.bins = name, bins
        self.ws, self.rb = f"{PREFIX}-{name}-ws", f"{PREFIX}-{name}-robot"
        self.net, self.net2 = f"{PREFIX}-{name}", f"{PREFIX}-{name}-2"
        self.sub, self.sub2 = f"10.213.{idx}", f"10.214.{idx}"
        self.ws_distro, self.robot_distro = ws, robot
        self.second = second_net
        self.domain = 100 + idx % 100

    def __enter__(self):
        self.close()
        sh("docker", "network", "create", "--subnet", self.sub + ".0/24", self.net)
        if self.second:
            sh("docker", "network", "create", "--subnet", self.sub2 + ".0/24", self.net2)
        for c, d, ip in ((self.ws, self.ws_distro, 2), (self.rb, self.robot_distro, 3)):
            sh("docker", "run", "-d", "--rm", "--init", "--name", c, "--hostname", c.split("-", 1)[1],
               "--network", self.net, "--ip", f"{self.sub}.{ip}", "--cap-add", "NET_ADMIN",
               "-v", f"{self.bins}:/ll:ro", "-v", f"{HERE}:/h:ro", *self.extra(c),
               f"lablink-ros-harness:{d}", "sleep", "3600")
        if self.second:
            sh("docker", "network", "connect", "--ip", f"{self.sub2}.3", self.net2, self.rb)
        self.on(self.rb, "ssh-keygen -A >/dev/null; /usr/sbin/sshd", root=True)
        key = self.on(self.ws, "ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519; cat ~/.ssh/id_ed25519.pub").stdout
        self.on(self.rb, f"echo '{key.strip()}' > ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys")
        fp = self.on(self.rb, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
        self.config(f"{self.sub}.3", fp)
        self.fp = fp
        self.daemon()
        return self

    def extra(self, container):
        """More arguments for `docker run`; for worlds built on this one."""
        return []

    def config(self, ip, fp):
        self.on(self.ws, f"""mkdir -p ~/.config/lablink ~/run; chmod 700 ~/run; cat > ~/.config/lablink/config.yaml <<'X'
sites:
  - id: lab
    name: Lab
    networks: [{{name: lan, cidr: {self.sub}.0/24, active_scan: false}}]
    devices:
      - {{name: robot, usernames: [lab], expected_ips: ["{ip}"], host_key_fingerprints: ["{fp}"]}}
X
chmod 600 ~/.config/lablink/config.yaml""")

    def daemon(self):
        self.on(self.ws, "pkill lablinkd; sleep 0.3; (LABLINK_LOG=info setsid /ll/lablinkd --no-mdns --no-color >~/daemon.log 2>&1 &)", check=False)
        for _ in range(60):
            r = self.ll("status", "robot", "--json", check=False)
            if r.returncode == 0:
                return
            time.sleep(0.5)
        raise RuntimeError("robot never became GREEN: " + r.stdout[-600:] + self.on(self.ws, "tail -5 ~/daemon.log").stdout)

    def on(self, c, cmd, root=False, check=True, timeout=180, detach=False):
        u = "root" if root else "lab"
        home = "/root" if root else "/home/lab"
        a = ["docker", "exec"] + (["-d"] if detach else []) + ["-u", u, "-e", f"HOME={home}", "-e", f"USER={u}",
             "-e", "XDG_RUNTIME_DIR=/home/lab/run", "-w", "/", c, "bash", "-c", cmd]
        return sh(*a, check=check, timeout=timeout)

    def ll(self, *args, check=True, timeout=240):
        q = " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)
        return self.on(self.ws, "/ll/lablink " + q, check=check, timeout=timeout)

    def ros(self, *args, **kw):
        r = self.ll("ros", *args, "--json", check=False, **kw)
        try:
            v = json.loads(r.stdout)
        except ValueError:
            raise RuntimeError(f"ros {args}: rc {r.returncode}: {r.stdout[-500:]}{r.stderr[-500:]}")
        v["_rc"] = r.returncode
        return v

    def node(self, env="", name="robot_talker", who=None):
        """Start a node the way a robot does: its own environment, no shell."""
        c = who or self.rb
        d = self.robot_distro if c == self.rb else self.ws_distro
        self.on(c, f"exec env {env} bash -c '. /opt/ros/{d}/setup.bash; exec python3 /h/node.py --ros-args -r __node:={name} -r __ns:=/ >>/tmp/{name}.log 2>&1'", detach=True)
        for _ in range(50):
            if self.pid(name, c):
                time.sleep(1.5)
                return self.pid(name, c)
            time.sleep(0.2)
        raise RuntimeError("node did not start: " + self.on(c, f"cat /tmp/{name}.log", check=False).stdout)

    def pid(self, name="robot_talker", c=None):
        return self.on(c or self.rb, f"pgrep -f '^python3.*__node:={name}' | head -1", check=False).stdout.strip()

    def bashrc(self, c, *lines):
        for l in lines:
            self.on(c, f"echo '{l}' >> ~/.bashrc")

    def block(self, c, *rules):
        for r in rules:
            self.on(c, f"iptables {r}", root=True)

    def no_multicast(self):
        # Like an access point: only what comes from the other machine is lost.
        for c, peer in ((self.ws, 3), (self.rb, 2)):
            self.block(c, f"-A INPUT -s {self.sub}.{peer} -d 224.0.0.0/4 -j DROP")

    def flows(self, listeners=1):
        """Independent of LabLink's probe: ros2 itself, both directions.
        `listeners`: so many nodes subscribe here; the one that is looked at
        may be the last that is found."""
        a = self.ll("ros", "exec", "robot", "--", "timeout", "15", "ros2", "topic", "echo", "--once",
                    "--no-daemon", "/chatter", "std_msgs/msg/String", check=False)
        got = "data: hi" in a.stdout
        tag = f"t{time.time_ns()}"
        self.ll("ros", "exec", "robot", "--", "timeout", "15", "ros2", "topic", "pub", "-w", str(listeners), "-t", "3",
                "/from_ws", "std_msgs/msg/String", "{data: " + tag + "}", check=False)
        time.sleep(0.5)
        sent = tag in self.on(self.rb, "cat /tmp/robot_talker.log", check=False).stdout
        return got, sent

    def close(self):
        for c in (self.ws, self.rb):
            sh("docker", "rm", "-f", c, check=False)
        for n in (self.net, self.net2):
            sh("docker", "network", "rm", n, check=False)

    def __exit__(self, *_):
        self.close()


class Case:
    """Collects expectations; every one is reported, not only the first."""

    def __init__(self):
        self.rows = []

    def ok(self, what, cond, detail=""):
        self.rows.append((what, bool(cond), "" if cond else str(detail)[:900]))
        return bool(cond)

    def causes(self, v, *want, blocking=True):
        have = {c["code"] for c in v["causes"] if c["blocking"] or not blocking}
        for w in want:
            self.ok(f"diagnosed {w}", w in have, sorted(have))

    def state(self, v, want):
        self.ok(f"state {want}", v["state"] == want, json.dumps({k: v.get(k) for k in ("state", "summary", "attempts", "needs")}))

    def clean(self, w, pid, keep=False):
        self.ok("robot node not restarted", pid and w.pid() == pid, f"{pid} -> {w.pid()}")
        # While a connection a person made is there, `ros2` here has the helper
        # that knows its robot (F9), one and in its domain. The robot has none.
        there = lambda c: [l for l in w.on(c, "pgrep -af 'lablink_probe|LLN u|ros2.daemon' | grep -v pgrep", check=False).stdout.splitlines() if l.strip()]
        self.ok("nothing left on the robot", not there(w.rb), there(w.rb))
        conn = w.ros("status")["connections"]; here = there(w.ws)
        dom = ((conn or [{}])[0].get("environment") or {}).get("domain")
        self.ok("here at most the helper of this connection", not here or (len(here) == 1 and f"--ros-domain-id {dom} " in here[0]), (dom, here))
        if conn and not keep:
            w.ros("disconnect", "robot"); t = time.time()
            # The helper was told to end; its process needs a moment to go.
            while there(w.ws) and time.time() - t < 5: time.sleep(0.2)
            if here: print(f"  the helper was gone {time.time() - t:.1f} s after disconnecting", flush=True)
        if not keep:
            self.ok("nothing at all after disconnecting", not there(w.ws) and not there(w.rb), there(w.ws) + there(w.rb))

    def works(self, w, listeners=1):
        g, s = w.flows(listeners)
        self.ok("ros2 receives the robot's topic", g)
        self.ok("the robot receives from here", s)


SCENARIOS = {}


def scenario(ws="humble", robot="humble", **kw):
    def deco(f):
        SCENARIOS[f.__name__] = (f, dict(ws=ws, robot=robot, **kw))
        return f
    return deco


def D(w, rmw=None, extra=""):
    return f"ROS_DOMAIN_ID={w.domain}" + (f" RMW_IMPLEMENTATION={rmw}" if rmw else "") + (" " + extra if extra else "")


@scenario()
def domain_mismatch(w, c):
    pid = w.node(D(w))
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", "export ROS_DOMAIN_ID=3")
    v = w.ros("check", "robot")
    c.causes(v, "domain-mismatch")
    c.ok("check changes nothing", not v["environment"] and v["state"] == "unverified", v["state"])
    v = w.ros("connect", "robot")
    c.state(v, "connected"); c.ok("exit 0", v["_rc"] == 0)
    c.works(w)
    v = w.ros("check", "robot")
    c.state(v, "connected")
    c.ok("status is current", w.ros("status", "robot")["connections"][0]["fresh"]); c.clean(w, pid)


@scenario()
def multicast_blocked_fast(w, c):
    w.no_multicast(); pid = w.node(D(w, FAST))
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}")
    v = w.ros("check", "robot"); c.causes(v, "multicast-blocked", "no-delivery")
    v = w.ros("connect", "robot"); c.state(v, "connected")
    c.ok("unicast", v["environment"] and not v["environment"]["multicast"])
    c.works(w); c.clean(w, pid)


@scenario()
def multicast_blocked_cyclone_humble(w, c):
    w.no_multicast(); pid = w.node(D(w, CYC))
    v = w.ros("connect", "robot"); c.state(v, "connected")
    c.ok("uses the node's own port", v["environment"] and v["environment"]["robot_ports"])
    c.works(w); c.clean(w, pid, keep=True)
    # The robot restarts its node (we do, not LabLink): the port changes.
    w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(0.5); pid = w.node(D(w, CYC))
    v = w.ros("check", "robot"); c.ok("lost node is not called connected", v["state"] not in ("connected", "limited"), v["state"])
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.works(w); c.clean(w, pid)


@scenario(ws="jazzy", robot="jazzy")
def multicast_blocked_cyclone_jazzy(w, c):
    w.no_multicast(); pid = w.node(D(w, CYC))
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.works(w); c.clean(w, pid)


@scenario(ws="jazzy", robot="jazzy")
def many_nodes_unicast_fast(w, c):
    w.no_multicast()
    for i in range(7):
        w.node(D(w, FAST), name=f"filler_{i}")
    pid = w.node(D(w, FAST))
    v = w.ros("connect", "robot", "--topic", "/chatter"); c.state(v, "connected"); c.works(w, listeners=8); c.clean(w, pid)


@scenario(ws="jazzy", robot="humble")
def humble_robot_jazzy_ws(w, c):
    pid = w.node(D(w, CYC))
    w.bashrc(w.ws, "source /opt/ros/jazzy/setup.bash", f"export ROS_DOMAIN_ID={w.domain}", f"export RMW_IMPLEMENTATION={CYC}")
    v = w.ros("check", "robot"); c.causes(v, "distro-mismatch", blocking=False)
    c.ok("matching vendors are not called healthy", v["state"] not in ("connected", "limited"), v["state"])
    c.ok("no message test across distributions", all(x["verdict"] != "pass" for x in v["checks"] if x["id"] == "delivery"))
    v = w.ros("connect", "robot"); c.state(v, "action-required"); c.ok("exit 7", v["_rc"] == 7, v["_rc"])
    c.ok("asks for cross-distro", any(n["permission"] == "cross-distro" for n in v["needs"]), v["needs"])
    v = w.ros("connect", "robot", "--allow", "cross-distro", "--topic", "/chatter"); c.state(v, "limited"); c.ok("exit 10", v["_rc"] == 10, v["_rc"])
    g, _ = w.flows(); c.ok("simple messages arrive", g); c.clean(w, pid)


@scenario(ws="humble", robot="jazzy")
def jazzy_robot_humble_ws(w, c):
    pid = w.node(D(w, FAST))
    v = w.ros("connect", "robot"); c.state(v, "action-required")
    v = w.ros("connect", "robot", "--allow", "cross-distro"); c.state(v, "limited"); c.clean(w, pid)


@scenario()
def cyclone_interface_missing_robot(w, c):
    w.on(w.rb, "echo '<CycloneDDS><Domain><General><Interfaces><NetworkInterface name=\"enP8p1s0\"/></Interfaces></General></Domain></CycloneDDS>' > ~/cyclone.xml")
    w.bashrc(w.rb, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}", f"export RMW_IMPLEMENTATION={CYC}", "export CYCLONEDDS_URI=file:///home/lab/cyclone.xml")
    v = w.ros("check", "robot"); c.causes(v, "interface-missing")
    v = w.ros("connect", "robot"); c.state(v, "action-required")
    c.ok("the proposed robot environment was tested", any(a["result"] == "robot-must-change" for a in v["attempts"]), v["attempts"])
    c.ok("nothing written on the robot", w.on(w.rb, "ls ~/.local/state/lablink 2>&1", check=False).returncode != 0)
    v = w.ros("connect", "robot", "--allow", "robot-env"); c.state(v, "action-required")
    w.on(w.rb, "exec bash -c '. /opt/ros/humble/setup.bash; . ~/.local/state/lablink/ros-env/connection-*.sh; exec python3 /h/node.py --ros-args -r __node:=robot_talker >>/tmp/robot_talker.log 2>&1'", detach=True)
    time.sleep(3); pid = w.pid()
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.works(w); c.clean(w, pid, keep=True)
    w.ros("disconnect", "robot")
    c.ok("disconnect removes the robot file", w.on(w.rb, "ls ~/.local/state/lablink/ros-env/connection-*.sh", check=False).returncode != 0)


@scenario(second_net=True)
def cyclone_bound_to_other_network(w, c):
    ifc = w.on(w.rb, f"ip -o -4 addr | awk '/{w.sub2}/{{print $2}}'").stdout.strip()
    pid = w.node(D(w, CYC, f"CYCLONEDDS_URI='<CycloneDDS><Domain><General><Interfaces><NetworkInterface name=\"{ifc}\"/></Interfaces></General></Domain></CycloneDDS>'"))
    v = w.ros("check", "robot"); c.causes(v, "interface-wrong")
    v = w.ros("connect", "robot"); c.state(v, "action-required"); c.clean(w, pid)


@scenario()
def cyclone_interface_wrong_here(w, c):
    pid = w.node(D(w, CYC))
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}", f"export RMW_IMPLEMENTATION={CYC}",
             'export CYCLONEDDS_URI="<CycloneDDS><Domain><General><Interfaces><NetworkInterface name=\\"wlan9\\"/></Interfaces></General></Domain></CycloneDDS>"'.replace('\\"', '"').replace('="<', "=<").replace('>"', '>'))
    v = w.ros("check", "robot"); c.causes(v, "interface-missing")
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.works(w); c.clean(w, pid)


@scenario()
def localhost_only_robot(w, c):
    pid = w.node(D(w, FAST, "ROS_LOCALHOST_ONLY=1"))
    v = w.ros("connect", "robot"); c.causes(v, "localhost-only"); c.state(v, "action-required")
    c.ok("not called connected", v["_rc"] == 7); c.clean(w, pid)


@scenario()
def stale_environment(w, c):
    pid = w.node(D(w, FAST))
    w.bashrc(w.rb, "source /opt/ros/humble/setup.bash", "export ROS_DOMAIN_ID=0")
    # The workstation: a terminal environment from another project, peers that moved.
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", "export ROS_DOMAIN_ID=0", f"export RMW_IMPLEMENTATION={CYC}", "export CYCLONEDDS_URI=/home/lab/gone.xml")
    v = w.ros("check", "robot"); c.causes(v, "domain-mismatch", "dds-config-unreadable"); c.causes(v, "stale-shell-env", "rmw-mismatch", blocking=False)
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.works(w); c.clean(w, pid)


@scenario()
def missing_middleware_here(w, c):
    w.on(w.ws, "rm -f /opt/ros/humble/lib/librmw_cyclonedds_cpp.so", root=True)
    pid = w.node(D(w, CYC))
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", f"export ROS_DOMAIN_ID={w.domain}", f"export RMW_IMPLEMENTATION={CYC}")
    v = w.ros("check", "robot"); c.causes(v, "rmw-not-installed")
    v = w.ros("connect", "robot"); c.state(v, "limited")
    c.ok("says that vendors are mixed", "mixing DDS vendors" in v["summary"], v["summary"]); c.clean(w, pid)


@scenario()
def no_ros_here(w, c):
    w.on(w.ws, "rm -rf /opt/ros", root=True); pid = w.node(D(w))
    v = w.ros("check", "robot"); c.causes(v, "ros-missing-here")
    v = w.ros("connect", "robot"); c.ok("not connected", v["state"] in ("action-required", "failed"), v["state"]); c.clean(w, pid)


@scenario()
def firewall_robot(w, c):
    pid = w.node(D(w)); w.block(w.rb, "-A INPUT -p udp -j DROP")
    v = w.ros("connect", "robot"); c.causes(v, "firewall-robot"); c.state(v, "action-required")
    c.ok("tells what to allow", any("allow UDP" in n["what"] for n in v["needs"]), v["needs"]); c.clean(w, pid)


@scenario()
def firewall_here_ufw(w, c):
    pid = w.node(D(w, FAST))
    w.on(w.ws, "sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; ufw --force enable; echo 'lab ALL=(ALL) NOPASSWD: /usr/sbin/ufw' > /etc/sudoers.d/lab", root=True)
    rules = lambda: w.on(w.ws, "ufw status | grep -c '^74\\|/udp'", root=True, check=False).stdout.strip()
    before = w.on(w.ws, "ufw status", root=True).stdout
    v = w.ros("connect", "robot"); c.causes(v, "firewall-here"); c.state(v, "action-required")
    c.ok("firewall untouched without permission", w.on(w.ws, "ufw status", root=True).stdout == before)
    v = w.ros("connect", "robot", "--allow", "firewall"); c.state(v, "connected"); c.works(w); c.clean(w, pid, keep=True)
    st = w.on(w.ws, "ufw status", root=True).stdout
    c.ok("the rule names only the robot", f"{w.sub}.3" in st and "Anywhere" not in st.split("----")[-1], st)
    w.ros("disconnect", "robot")
    c.ok("disconnect restores the firewall", w.on(w.ws, "ufw status", root=True).stdout == before, w.on(w.ws, "ufw status", root=True).stdout)


@scenario()
def failed_repair_rolls_back(w, c):
    # ufw is one obstacle, a raw rule behind it another: allowing UDP in ufw
    # does not help, so the rule must go again.
    pid = w.node(D(w, FAST))
    w.on(w.ws, "sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; ufw --force enable; echo 'lab ALL=(ALL) NOPASSWD: /usr/sbin/ufw' > /etc/sudoers.d/lab", root=True)
    w.block(w.ws, f"-t raw -A PREROUTING -p udp -s {w.sub}.3 -j DROP")
    before = w.on(w.ws, "ufw status", root=True).stdout
    v = w.ros("connect", "robot", "--allow", "firewall")
    c.ok("not connected", v["state"] not in ("connected", "limited"), v["state"])
    c.ok("reports the rollback", any(a["rolled_back"] for a in v["attempts"]), v["attempts"])
    c.ok("firewall is as before", w.on(w.ws, "ufw status", root=True).stdout == before)
    c.ok("no environment left", not v["environment"] and not v["env_file"])
    c.clean(w, pid)


@scenario()
def verified_config_survives_a_failed_repair(w, c):
    pid = w.node(D(w)); v = w.ros("connect", "robot"); c.state(v, "connected")
    f = "~/.local/state/lablink/ros/lab+robot"
    a = w.on(w.ws, f"cat {f}/env.sh").stdout
    w.block(w.rb, "-A INPUT -p udp -j DROP")
    v = w.ros("connect", "robot"); c.ok("reports the failure", v["_rc"] not in (0, 10), v["state"])
    c.ok("last verified environment kept", w.on(w.ws, f"cat {f}/env.sh").stdout == a)
    c.ok("no candidate left", w.on(w.ws, f"ls {f}").stdout.split() == ["env.sh", "profile.json"], w.on(w.ws, f"ls {f}").stdout)
    w.on(w.rb, "iptables -F", root=True)
    v = w.ros("check", "robot"); c.state(v, "connected"); c.clean(w, pid)


@scenario()
def client_isolation(w, c):
    # SSH passes (as through a relay), nothing else does.
    pid = w.node(D(w))
    for x, o in ((w.ws, "s"), (w.rb, "d")):
        w.block(x, "-A INPUT -p udp -j DROP", "-A INPUT -p icmp -j DROP")
    v = w.ros("connect", "robot"); c.causes(v, "client-isolation"); c.state(v, "action-required")
    r = w.ll("status", "robot", check=False)
    c.ok("SSH alone is not a connection", v["_rc"] == 7, v["_rc"]); c.clean(w, pid)


@scenario()
def fragments_lost(w, c):
    pid = w.node(D(w, FAST))
    for x in (w.ws, w.rb):
        w.on(x, "nft -v >/dev/null 2>&1 || true", root=True)
        w.block(x, "-t raw -A PREROUTING -p udp -m length --length 4000:65535 -j DROP")
    v = w.ros("connect", "robot"); c.causes(v, "fragments-lost", blocking=False); c.state(v, "limited"); c.clean(w, pid)


@scenario()
def incompatible_qos(w, c):
    pid = w.node(D(w, FAST))
    w.bashrc(w.ws, "source /opt/ros/humble/setup.bash")
    # A viewer here that insists on reliable data from a best-effort publisher.
    w.on(w.ws, f"exec env {D(w, FAST)} bash -c '. /opt/ros/humble/setup.bash; exec ros2 topic echo --no-daemon --qos-reliability reliable /scan_like std_msgs/msg/String >/tmp/v.log 2>&1'", detach=True)
    time.sleep(2)
    v = w.ros("connect", "robot", "--topic", "/scan_like"); c.causes(v, "qos-incompatible", blocking=False); c.state(v, "limited")
    c.ok("the topic itself arrives with matching QoS", not any(x["code"] == "topic-silent" for x in v["causes"])); c.clean(w, pid)


@scenario()
def custom_message_missing_here(w, c):
    # A robot-only package, and one whose definition differs.
    w.on(w.ws, "rm -rf /opt/ros/humble/share/diagnostic_msgs /opt/ros/humble/local/lib/python3.10/dist-packages/diagnostic_msgs", root=True)
    w.on(w.rb, "sed -i 's/^float32 temperature.*//;$a float32 extra' /opt/ros/humble/share/std_msgs/msg/Header.msg", root=True)
    pid = w.node(D(w, FAST))
    w.on(w.rb, f"exec env {D(w, FAST)} bash -c '. /opt/ros/humble/setup.bash; ros2 topic pub -r 2 /diag diagnostic_msgs/msg/DiagnosticStatus {{}} & exec ros2 topic pub -r 2 /hdr std_msgs/msg/Header {{}}' >/tmp/d.log 2>&1", detach=True)
    time.sleep(3)
    v = w.ros("connect", "robot", "--topic", "/diag")
    c.causes(v, "missing-message-type", "type-definition-mismatch", blocking=False); c.state(v, "limited"); c.clean(w, pid)


@scenario()
def address_change_recovers(w, c):
    """The robot gets a new address; same host key, no new pin, no user."""
    w.no_multicast(); pid = w.node(D(w, FAST)); v = w.ros("connect", "robot"); c.state(v, "connected")
    old = v["environment"]["robot_address"]
    w.on(w.rb, f"ip addr add {w.sub}.77/24 dev eth0; ip addr del {w.sub}.3/24 dev eth0; ip addr show eth0 | grep -q '{w.sub}.77' || ip addr add {w.sub}.77/24 dev eth0", root=True)
    w.on(w.ws, "ping -c 2 -W 1 %s.77" % w.sub, root=True, check=False)
    w.config(f"{w.sub}.77", w.fp); w.daemon()
    # The running node still announces its old address: reachable machine,
    # unreachable node. LabLink says so and leaves the restart to us.
    v = w.ros("connect", "robot"); c.causes(v, "graph-hidden"); c.state(v, "action-required"); c.clean(w, pid, keep=True)
    w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(0.5); pid = w.node(D(w, FAST))
    v = w.ros("connect", "robot"); c.state(v, "connected")
    c.ok("follows the new address", v["environment"]["robot_address"] == f"{w.sub}.77" != old, v["environment"]); c.works(w); c.clean(w, pid)


@scenario()
def identity_mismatch_stops_everything(w, c):
    pid = w.node(D(w)); v = w.ros("connect", "robot"); c.state(v, "connected")
    w.on(w.rb, "rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; pkill -o sshd; sleep 0.3; /usr/sbin/sshd", root=True)
    n = "wc -l < /tmp/robot_talker.log"
    r = w.ll("ros", "connect", "robot", "--json", check=False)
    c.ok("refused", r.returncode in (1, 5, 6), r.returncode); c.ok("never connected", '"state": "connected"' not in r.stdout, r.stdout)
    c.clean(w, pid)


@scenario(ws="jazzy", robot="jazzy")
def daemon_recovers_by_itself(w, c):
    """Background monitoring: a robot that comes back with another domain is
    reconnected without a command."""
    pid = w.node(D(w, CYC)); v = w.ros("connect", "robot"); c.state(v, "connected")
    w.ll("ros", "policy", "robot", "--interval", "60")
    # Gone: an old success must stop being shown as current.
    w.on(w.rb, "ip link set eth0 down", root=True)
    for _ in range(40):
        time.sleep(1.5)
        p = w.ros("status", "robot")
        if p["_rc"] == 5:
            break
    c.ok("an offline robot is not shown as connected", p["_rc"] == 5, p["_rc"])
    w.on(w.rb, "ip link set eth0 up", root=True)
    w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(0.5)
    w.domain += 1; pid = w.node(D(w, CYC))
    for _ in range(60):
        time.sleep(3)
        p = w.ros("status", "robot")["connections"][0]
        if p["environment"]["domain"] == w.domain and p["state"] == "connected":
            break
    c.ok("recovered in the background", p["environment"]["domain"] == w.domain and p["state"] == "connected", {k: p[k] for k in ("state", "summary", "retry")})
    h = [e["event"] for e in w.ros("history", "robot")["history"]]
    c.ok("history shows it", "recover" in h, h); c.works(w); c.clean(w, pid)


@scenario()
def relay_through_client_isolation(w, c):
    """Nothing but SSH passes, and the robot keeps ROS to itself: the relay
    carries topics both ways, survives being killed, and ends on time."""
    pid = w.node(D(w, CYC, "ROS_LOCALHOST_ONLY=1"))
    for x in (w.ws, w.rb):
        w.block(x, "-A INPUT -p udp ! -i lo -j DROP", "-A INPUT -p icmp -j DROP")
    v = w.ros("connect", "robot"); c.state(v, "action-required")
    c.ok("asks for the relay", any(n["permission"] == "relay" for n in v["needs"]), v["needs"])
    # [_]: never the shell that asks. A busy computer showed it to itself.
    found = w.on(w.rb, "pgrep -af '[_]lablink_relay_'", check=False).stdout.strip()
    c.ok("nothing started on the robot", not found, found)
    v = w.ros("connect", "robot", "--allow", "relay", "--send", "/from_ws", "--topic", "/chatter"); c.state(v, "limited")
    c.works(w)
    rel = lambda: w.ros("status", "robot")
    for side in (w.rb, w.ws):
        w.on(side, "pkill -f '^python3 -c .*_lablink_relay_'", check=False)
        t = time.time()
        while time.time() - t < 60 and not (rel()["_rc"] == 10 and rel()["connections"][0]["relay"]["restarts"]):
            time.sleep(0.5)
        c.ok("recovers after its process was killed", rel()["_rc"] == 10, rel()["connections"][0]["summary"])
    c.works(w)
    for _ in range(2):
        w.ros("disconnect", "robot")
        w.ros("connect", "robot", "--allow", "relay", "--send", "/from_ws")
        c.ok("connects again right after a disconnect", rel()["_rc"] == 10, rel()["connections"][0]["summary"])
    w.ll("ros", "policy", "robot", "--allow", "relay", "--for", "3s"); time.sleep(16)
    c.ok("ends with its permission", rel()["_rc"] == 7, rel()["connections"][0]["summary"])
    n = "pgrep -f '^python3 -c .*_lablink_relay_'"
    c.ok("no relay process on either side", not (w.on(w.rb, n, check=False).stdout + w.on(w.ws, n, check=False).stdout).strip())
    c.clean(w, pid)


@scenario()
def firewall_permission_expires(w, c):
    pid = w.node(D(w, FAST))
    w.on(w.ws, "sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; ufw --force enable; ufw allow 9999/udp; echo 'lab ALL=(ALL) NOPASSWD: /usr/sbin/ufw' > /etc/sudoers.d/lab", root=True)
    st = lambda: w.on(w.ws, "ufw show added", root=True).stdout
    before = st()
    v = w.ros("connect", "robot", "--allow", "firewall", "--for", "20s"); c.state(v, "connected")
    c.ok("one narrow rule", st() != before and f"from {w.sub}.3 " in st(), st())
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.works(w)
    time.sleep(max(0, 21)); v = w.ros("check", "robot")
    c.ok("expired: the rule is gone, the user's own rule stays", st() == before, st())
    c.ok("and the connection is not claimed", v["_rc"] not in (0, 10), v["state"])
    v = w.ros("connect", "robot"); c.state(v, "action-required"); c.ok("not applied again", st() == before); c.clean(w, pid)


def run_one(name, idx, bins):
    f, kw = SCENARIOS[name]
    c, t = Case(), time.time()
    try:
        with World(name.replace("_", "-"), idx, bins=bins, **kw) as w:
            try:
                f(w, c)
            except Exception:
                import traceback; traceback.print_exc()
                sys.stderr.write(w.on(w.ws, "tail -5 ~/daemon.log", check=False).stdout)
                raise
    except Exception as e:
        c.ok("scenario ran", False, f"{type(e).__name__}: {e}")
    return name, c.rows, time.time() - t


def main():
    a = argparse.ArgumentParser()
    a.add_argument("scenarios", nargs="*")
    a.add_argument("--build", action="store_true")
    a.add_argument("--bin", default=str(ROOT / "target/debug"))
    a.add_argument("--jobs", type=int, default=6)
    a.add_argument("--json")
    a.add_argument("--list", action="store_true")
    a = a.parse_args()
    if a.list:
        print("\n".join(SCENARIOS)); return 0
    if a.build:
        for d in ("humble", "jazzy"):
            sh("docker", "build", "-q", "--build-arg", f"DISTRO={d}", "-t", f"lablink-ros-harness:{d}", str(HERE), timeout=1800)
    names = a.scenarios or list(SCENARIOS)
    bad = 0; out = {}
    order = list(SCENARIOS)
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for f in cf.as_completed([ex.submit(run_one, n, order.index(n) + 1, a.bin) for n in names]):
            n, rows, dt = f.result()
            fails = [r for r in rows if not r[1]]
            bad += bool(fails); out[n] = {"passed": not fails, "seconds": round(dt, 1), "checks": rows}
            print(f"{'PASS' if not fails else 'FAIL'}  {n}  ({len(rows) - len(fails)}/{len(rows)}, {dt:.0f} s)", flush=True)
            for w, _, d in fails:
                print(f"      {w}: {d}", flush=True)
    print(f"{len(names) - bad}/{len(names)} scenarios passed")
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
