#!/usr/bin/env python3
"""Transport modes end to end, simulated: the machines, daemon, SSH and ROS 2
are those of tests/ros-harness/run.py; the thresholds are in THRESHOLDS.md.
In every scenario a watcher on both machines records any relay process that
ever runs, so "the relay stayed off" is seen, not concluded from a status.

  tests/ros-transport/run.py [--bin DIR] [--old DIR ...] [--jobs N] [--json FILE] [scenario ...]
"""
import argparse, concurrent.futures as cf, importlib.util, json, re, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Both files are called run.py.
_spec = importlib.util.spec_from_file_location("harness_run", HERE.parent / "ros-harness/run.py")
H = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(H)

H.PREFIX = "lltr"
CYC, FAST, D = H.CYC, H.FAST, H.D
SCEN, OLD = {}, []


class World(H.World):
    def __enter__(self):
        super().__enter__()
        for c in (self.ws, self.rb):
            H.sh("docker", "cp", "-q", str(HERE), f"{c}:/t")
            # Brackets: the watcher must not see itself.
            self.on(c, "while :; do t=$(date +%s.%N); for p in $(pgrep -f '^(python3 -c |lablink-ros-relay-).*[_]lablink_relay_'); do echo $t relay $p >> /tmp/relays; done; "
                    "for p in $(pgrep -f '^python3 -c .*[_]lablink_probe_'); do grep -q _lablink_relay_ /proc/$p/cmdline 2>/dev/null || echo $t probe $p >> /tmp/relays; done; sleep 0.1; done", root=True, detach=True)
        return self

    def isolate(self):
        """Nothing passes between the two but TCP; each still hears itself."""
        for c, peer in ((self.ws, 3), (self.rb, 2)):
            self.block(c, f"-A INPUT -p udp -s {self.sub}.{peer} -j DROP", f"-A INPUT -p icmp -s {self.sub}.{peer} -j DROP")

    def relays(self, forget=False):
        n = 0
        for c in (self.ws, self.rb):
            n += int(self.on(c, "grep -c relay /tmp/relays 2>/dev/null; true", root=True).stdout or 0)
            if forget:
                self.on(c, ": > /tmp/relays", root=True)
        return n

    def seen(self, what, since):
        """When programs of one kind were seen, on either machine."""
        out = []
        for c in (self.ws, self.rb):
            for l in self.on(c, f"grep {what} /tmp/relays 2>/dev/null; true", root=True).stdout.splitlines():
                if float(l.split()[0]) >= since:
                    out.append(float(l.split()[0]))
        return sorted(out)

    def own(self, rmw=FAST, extra=""):
        """The user's own, working ROS setup on the workstation."""
        self.bashrc(self.ws, f"source /opt/ros/{self.ws_distro}/setup.bash", f"export ROS_DOMAIN_ID={self.domain}",
                    f"export RMW_IMPLEMENTATION={rmw}", *([extra] if extra else []))

    def home(self):
        """Everything of the user's that LabLink could have changed."""
        return self.on(self.ws, "find ~ -type f -not -path '*/.local/state/lablink/*' -not -path '*/.ros/*' "
                       "-not -name daemon.log -not -path '*/run/*' -exec sha256sum {} + | sort -k2; "
                       "sha256sum /etc/environment /etc/profile.d/* ", root=False).stdout

    def files(self):
        d = "~/.local/state/lablink/ros/lab+robot"
        return self.on(self.ws, f"cd {d} 2>/dev/null && ls && cat env.sh fastdds.xml 2>/dev/null", check=False).stdout

    def ufw(self):
        self.on(self.ws, "sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; ufw --force enable; "
                "echo 'lab ALL=(ALL) NOPASSWD: /usr/sbin/ufw' > /etc/sudoers.d/lab", root=True)


class Case(H.Case):
    def used(self, w, v, want, bridge=False):
        t = v["transport"]
        self.ok(f"in use: {want}", t["effective"] == want, json.dumps({"t": t, "summary": v["summary"], "attempts": v.get("attempts")}))
        self.ok("relay " + ("running" if bridge else "off"), t["bridge_active"] == bridge, t)
        s = w.ros("status", "robot")["connections"][0]["transport"]
        self.ok("status says the same", (s["effective"], s["requested"]) == (want, t["requested"]), s)

    def clean(self, w, pid):
        # A relay that was asked for is no leftover; one after this is.
        if w.ros("status")["connections"]:
            w.ros("disconnect", "robot"); time.sleep(4)
        super().clean(w, pid)

    def no_relay(self, w):
        n = w.relays()
        self.ok("no relay process ever ran on either machine", n == 0, n)

    def relay_ended_first(self, w, since):
        """Seen on the machines: the last relay process, then the first test."""
        r, p = w.seen("relay", since), w.seen("probe", since)
        self.ok("the relay ran, and a test followed", r and p, (len(r), len(p)))
        self.ok("the relay's processes had ended before anything else started", r and p and r[-1] < p[0], (r[-1:], p[:1]))

    def finding(self, v, name, side=None, field="causes"):
        have = [(c.get("finding") or c["code"], c["side"]) for c in v[field]]
        self.ok(f"names {name}" + (f" on {side}" if side else ""),
                any(n == name and side in (None, s) for n, s in have), have)


def scenario(ws="humble", robot="humble", **kw):
    def deco(f):
        SCEN[f.__name__] = (f, dict(ws=ws, robot=robot, **kw))
        return f
    return deco


def native(w, c, rmw):
    pid = w.node(D(w, rmw)); w.own(rmw); before = w.home()
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.used(w, v, "native-dds")
    c.ok("no environment was made", not v["environment"] and "env.sh" not in w.files(), w.files())
    c.works(w)
    c.ok("nothing of the user's changed", w.home() == before)
    d = w.ros("doctor", "robot"); c.ok("doctor: native works", d["_rc"] == 0 and d["native"]["works"], d["summary"])
    v = w.ros("check", "robot"); c.state(v, "connected"); c.used(w, v, "native-dds")
    c.ok("round trip measured", (v["flow"] or {}).get("rtt_us"), v["flow"])
    c.no_relay(w); c.clean(w, pid)


@scenario()
def native_untouched_fast(w, c):
    native(w, c, FAST)


@scenario(ws="jazzy", robot="jazzy")
def native_untouched_cyclone(w, c):
    native(w, c, CYC)


@scenario()
def native_with_own_peer_file(w, c):
    """Multicast is blocked, and the user already solved it with peers."""
    w.no_multicast()
    pid = w.node(D(w, CYC, "CYCLONEDDS_URI='<CycloneDDS><Domain><Discovery><ParticipantIndex>auto</ParticipantIndex></Discovery></Domain></CycloneDDS>'"))
    w.on(w.ws, f"echo '<CycloneDDS><Domain><Discovery><ParticipantIndex>auto</ParticipantIndex><Peers><Peer address=\"{w.sub}.3\"/></Peers></Discovery></Domain></CycloneDDS>' > ~/peers.xml")
    w.own(CYC, "export CYCLONEDDS_URI=file:///home/lab/peers.xml"); before = w.home()
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.used(w, v, "native-dds")
    c.works(w); c.ok("nothing of the user's changed", w.home() == before); c.no_relay(w); c.clean(w, pid)


def blocked(w, c, rmw):
    w.no_multicast(); pid = w.node(D(w, rmw)); w.own(rmw); before = w.home()
    d = w.ros("doctor", "robot"); c.ok("doctor: exit 11", d["_rc"] == 11, d["_rc"])
    c.finding(d, "multicast-blocked", "between"); c.finding(d, "not-discovered", "between")
    c.ok("proposes, applies nothing", d["proposals"] and "env.sh" not in w.files(), d["proposals"])
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.used(w, v, "managed-dds")
    c.ok("tried the user's own first", v["attempts"][0]["environment"].startswith("your own"), v["attempts"])
    c.works(w); c.ok("nothing of the user's changed", w.home() == before); c.no_relay(w); c.clean(w, pid)


@scenario()
def multicast_blocked_fast(w, c):
    blocked(w, c, FAST)


@scenario()
def multicast_blocked_cyclone(w, c):
    blocked(w, c, CYC)


@scenario(ws="jazzy", robot="jazzy")
def multicast_blocked_cyclone_jazzy(w, c):
    blocked(w, c, CYC)


@scenario(ws="jazzy", robot="jazzy")
def multicast_blocked_fast_jazzy(w, c):
    blocked(w, c, FAST)


@scenario()
def multicast_one_way(w, c):
    """The robot hears this computer, not the other way round."""
    w.block(w.ws, f"-A INPUT -s {w.sub}.3 -d 224.0.0.0/4 -j DROP")
    pid = w.node(D(w, CYC)); w.own(CYC)
    d = w.ros("doctor", "robot"); c.finding(d, "multicast-only-to-robot", "between")
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected")
    c.ok("DDS is in use", v["transport"]["effective"] in ("native-dds", "managed-dds"), v["transport"])
    c.works(w); c.no_relay(w); c.clean(w, pid)


@scenario()
def discovered_but_no_data(w, c):
    """Discovery passes, user data does not: Fast DDS's data ports are the odd
    ones. No setting of DDS gets around that."""
    pid = w.node(D(w, FAST)); w.own(FAST); lo = 7400 + 250 * w.domain
    ports = ",".join(str(lo + 11 + 2 * i) for i in range(15))
    for x in (w.ws, w.rb):
        w.block(x, f"-A INPUT -p udp ! -i lo -m multiport --dports {ports} -j DROP")
    shm = lambda: w.on(w.rb, "ls /dev/shm | wc -l").stdout.strip(); before = shm()
    d = w.ros("doctor", "robot"); c.ok("not called healthy", d["_rc"] == 11, d["summary"])
    for _ in range(20):  # the test's last program may still be closing
        if shm() == before:
            break
        time.sleep(0.5)
    c.ok("a failed test leaves no shared memory on the robot", shm() == before, (before, shm()))
    c.finding(d, "discovered-but-no-data", "between")
    f = d["native"]["flow"] or {}
    c.ok("discovery and delivery are told apart", f.get("found_robot") and f.get("found_here") and not f.get("to_here"), f)
    v = w.ros("connect", "robot", "--mode", "dds"); c.ok("fails", v["_rc"] not in (0, 10), v["state"]); c.used(w, v, None)
    c.no_relay(w); c.clean(w, pid)


@scenario()
def firewall_one_way(w, c):
    pid = w.node(D(w, FAST)); w.own(FAST); w.ufw()
    rules = lambda: w.on(w.ws, "ufw show added", root=True).stdout
    before = rules()
    d = w.ros("doctor", "robot"); c.finding(d, "asymmetric-path", "here")
    r = [r for x, r in zip(d["causes"], d["remedies"]) if x["code"] == "firewall-here"]
    c.ok("the correction names its permission", r and r[0]["permission"] == "firewall" and not r[0]["restart"], r)
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "action-required"); c.used(w, v, None)
    c.ok("shown as proposed", v["transport"]["configuration"] == "proposed", v["transport"])
    c.ok("firewall untouched", rules() == before)
    v = w.ros("connect", "robot", "--mode", "dds", "--allow", "firewall"); c.state(v, "connected"); c.used(w, v, "managed-dds"); c.works(w)
    w.ros("disconnect", "robot"); c.ok("disconnect restores the firewall", rules() == before, rules())
    c.no_relay(w); c.clean(w, pid)


@scenario()
def isolation_fails_explicitly_then_relay_then_back(w, c):
    """Nothing but SSH passes. DDS says so and starts nothing; the relay runs
    only when asked for; asking for DDS again ends it at once."""
    pid = w.node(D(w, CYC)); w.own(CYC)
    w.isolate()
    for m in ("dds", "direct"):
        v = w.ros("connect", "robot", "--mode", m, "--allow", "relay")
        c.causes(v, "client-isolation"); c.ok(f"{m} fails with a permitted relay", v["_rc"] not in (0, 10), v["state"]); c.used(w, v, None)
        c.ok("says what else there is", any("--mode relay" in n["what"] for n in v["needs"]), v["needs"])
    c.no_relay(w)
    v = w.ros("connect", "robot", "--mode", "relay"); c.state(v, "action-required"); c.no_relay(w)
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws"); c.state(v, "limited"); c.used(w, v, "relay", bridge=True); c.works(w)
    env = w.files(); t = time.time()
    v = w.ros("connect", "robot", "--mode", "dds", "--send", "none"); c.ok("dds fails", v["_rc"] not in (0, 10), v["state"]); c.used(w, v, None)
    c.ok("no relay process is left when connect returns", not w.seen("relay", time.time() - 0.3), "")
    w.relays(forget=True); time.sleep(6); c.no_relay(w)
    r = w.ll("ros", "exec", "robot", "--", "true", check=False); c.ok("no environment is offered", r.returncode != 0)
    r = w.ll("ros", "rollback", "robot", "--json", check=False); c.ok("no rollback to a relay while `dds` is in force", r.returncode == 7 and "--mode relay" in r.stdout, r.stdout[-300:])
    time.sleep(4); c.no_relay(w)
    v = w.ros("connect", "robot", "--mode", "relay", "--send", "/from_ws"); c.used(w, v, "relay", bridge=True)
    c.ok("the environment is back, byte for byte", w.files() == env, w.files())
    v = w.ros("check", "robot"); c.state(v, "limited"); c.used(w, v, "relay", bridge=True); c.works(w)
    # A setting for all connections counts as soon as this one has none.
    w.ros("connect", "robot", "--via", "auto"); w.ros("mode", "dds"); time.sleep(4); w.relays(forget=True); time.sleep(4)
    c.no_relay(w); s = w.ros("status", "robot")["connections"][0]
    c.ok("the relay is off and said to be", s["transport"]["effective"] is None and s["state"] == "action-required", s["summary"])
    c.clean(w, pid)


def limit_is_kept(w, c, how):
    """DDS is healthy the whole time and would let every program here command
    the robot. While topics are named it is never used: not by `auto`, not
    without a mode, not when the relay's permission ends, not by the daemon,
    not by a rollback. `dds` is refused and changes nothing."""
    pid = w.node(D(w, FAST)); w.own(FAST)
    free = w.ros("connect", "robot", "--mode", "auto"); c.used(w, free, "native-dds"); c.ok("DDS is said not to limit", free["transport"]["commands"] == "not-limited", free["transport"])
    w.relays(forget=True)
    v = w.ros("connect", "robot", *how, "--send", "/from_ws"); c.state(v, "action-required"); c.used(w, v, None); c.no_relay(w)
    c.ok("says why, and both ways out", "--send none" in v["summary"] and "--allow relay" in v["summary"], v["summary"])
    r = w.ll("ros", "exec", "robot", "--", "true", check=False); c.ok("no environment is offered", r.returncode != 0)
    v = w.ros("connect", "robot", "--allow", "relay", "--for", "10m"); c.used(w, v, "relay", bridge=True); c.works(w)
    c.ok("only named topics", v["transport"]["commands"] == "named-topics" and v["transport"]["limited"], v["transport"])
    r = w.ll("ros", "connect", "robot", "--mode", "dds", "--json", check=False); c.ok("dds is refused", r.returncode == 2 and "--send none" in r.stdout + r.stderr, (r.returncode, (r.stdout + r.stderr)[-300:]))
    s = w.ros("status", "robot")["connections"][0]; c.ok("and the relay goes on", s["transport"]["effective"] == "relay" and s["transport"]["bridge_active"], s["transport"])
    r = w.ll("ros", "rollback", "robot", "--json", check=False); s = w.ros("status", "robot")["connections"][0]["transport"]; c.ok("no rollback to DDS", s["effective"] in (None, "relay"), (r.returncode, s))
    w.ros("connect", "robot", *how, "--allow", "relay", "--for", "10m")
    w.ros("policy", "robot", "--allow", "none"); w.relays(forget=True); time.sleep(12); w.daemon(); time.sleep(12); c.no_relay(w)
    s = w.ros("status", "robot")["connections"][0]; c.ok("the permission ended: nothing takes its place", s["transport"]["effective"] is None and s["state"] == "action-required", s)
    v = w.ros("connect", "robot"); c.used(w, v, None)
    # The connection's own mode wins over the one for all; without one, `dds`
    # for all and the limit exclude each other, and nothing is connected.
    w.ros("mode", "dds"); v = w.ros("connect", "robot"); c.used(w, v, None); c.ok("a mode for all does not lift it either", "--send none" in v["summary"], v["summary"]); w.ros("mode", "unset")
    v = w.ros("connect", "robot", "--mode", "auto", "--send", "none"); c.used(w, v, "native-dds"); c.works(w); c.clean(w, pid)


@scenario()
def a_limit_on_commands_is_kept_by_auto(w, c):
    limit_is_kept(w, c, ["--mode", "auto"])


@scenario()
def a_limit_on_commands_is_kept_without_a_mode(w, c):
    limit_is_kept(w, c, ["--via", "auto"])


@scenario()
def relay_only_never_uses_dds(w, c):
    pid = w.node(D(w, FAST)); w.own(FAST)
    v = w.ros("connect", "robot", "--mode", "relay"); c.state(v, "action-required"); c.used(w, v, None)
    c.ok("no DDS was tried", not any(a["result"] != "not-allowed" for a in v["attempts"]), v["attempts"])
    v = w.ros("check", "robot"); c.ok("a check does not turn it into DDS", v["_rc"] not in (0, 10), v["state"]); c.used(w, v, None)
    r = w.ll("ros", "benchmark", "robot", "--seconds", "3", check=False); c.ok("nothing to measure", r.returncode == 1, r.stdout[-200:])
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/from_ws"); c.used(w, v, "relay", bridge=True); c.works(w); c.clean(w, pid)


@scenario(second_net=True)
def wrong_interface_both_ends(w, c):
    """Cyclone is bound to the wrong network on each side."""
    ifc = w.on(w.rb, f"ip -o -4 addr | awk '/{w.sub2}/{{print $2}}'").stdout.strip()
    x = lambda i: f"<CycloneDDS><Domain><General><Interfaces><NetworkInterface name=\"{i}\"/></Interfaces></General></Domain></CycloneDDS>"
    w.on(w.ws, "ip link add dummy9 type dummy; ip addr add 10.99.0.1/24 dev dummy9; ip link set dummy9 up multicast on", root=True)
    w.on(w.ws, f"echo '{x('dummy9')}' > ~/c.xml"); w.on(w.rb, f"echo '{x(ifc)}' > ~/c.xml")
    pid = w.node(D(w, CYC, "CYCLONEDDS_URI=file:///home/lab/c.xml")); w.own(CYC, "export CYCLONEDDS_URI=file:///home/lab/c.xml")
    d = w.ros("doctor", "robot"); c.finding(d, "interface-wrong", "here"); c.finding(d, "interface-wrong", "robot")
    v = w.ros("connect", "robot", "--mode", "dds", "--allow", "robot-env"); c.state(v, "action-required"); c.used(w, v, None)
    c.clean(w, pid)
    w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(0.5)
    w.on(w.rb, "exec bash -c '. /opt/ros/humble/setup.bash; . ~/.local/state/lablink/ros-env/connection-*.sh; exec python3 /h/node.py --ros-args -r __node:=robot_talker >>/tmp/robot_talker.log 2>&1'", detach=True)
    time.sleep(3); pid = w.pid()
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.used(w, v, "managed-dds"); c.works(w)
    c.no_relay(w); c.clean(w, pid)


@scenario()
def stale_address(w, c):
    """The robot moved; its node still asks to be reached at the old address."""
    pid = w.node(D(w, FAST)); w.own(FAST); v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected")
    w.on(w.rb, f"ip addr add {w.sub}.77/24 dev eth0; ip addr del {w.sub}.3/24 dev eth0; ip addr show eth0 | grep -q '{w.sub}.77' || ip addr add {w.sub}.77/24 dev eth0", root=True)
    w.config(f"{w.sub}.77", w.fp); w.daemon()
    v = w.ros("connect", "robot", "--mode", "dds"); c.ok("not called connected", v["_rc"] not in (0, 10), v["state"])
    c.clean(w, pid); w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(0.5); pid = w.node(D(w, FAST))
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.works(w); c.no_relay(w); c.clean(w, pid)


@scenario()
def discovery_server_humble(w, c):
    server(w, c)


@scenario(ws="jazzy", robot="jazzy")
def discovery_server_jazzy(w, c):
    server(w, c)


def server(w, c):
    """The robot's nodes use a discovery server of their own."""
    w.no_multicast()
    w.on(w.rb, f"exec bash -c '. /opt/ros/{w.robot_distro}/setup.bash; exec fastdds discovery -i 0 -l 0.0.0.0 -p 11811 >/tmp/ds.log 2>&1'", detach=True)
    time.sleep(2); pid = w.node(D(w, FAST, "ROS_DISCOVERY_SERVER=127.0.0.1:11811"))
    d = w.ros("doctor", "robot"); c.finding(d, "joinable-discovery-server", "between")
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.used(w, v, "managed-dds")
    c.works(w); c.no_relay(w); w.on(w.rb, "pkill -f 'fast.*discovery'", check=False); c.clean(w, pid)


@scenario()
def domain_and_localhost(w, c):
    pid = w.node(D(w, FAST)); w.bashrc(w.ws, "source /opt/ros/humble/setup.bash", "export ROS_DOMAIN_ID=3", "export ROS_LOCALHOST_ONLY=1")
    d = w.ros("doctor", "robot"); c.finding(d, "domain-mismatch", "between"); c.finding(d, "localhost-only", "here")
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "connected"); c.used(w, v, "managed-dds"); c.works(w); c.no_relay(w); c.clean(w, pid)


@scenario(ws="jazzy", robot="humble")
def other_distribution(w, c):
    pid = w.node(D(w, CYC)); w.own(CYC)
    v = w.ros("connect", "robot", "--mode", "dds"); c.state(v, "action-required"); c.used(w, v, None)
    v = w.ros("connect", "robot", "--mode", "dds", "--allow", "cross-distro"); c.state(v, "limited")
    c.ok("DDS is in use", v["transport"]["effective"] in ("native-dds", "managed-dds"), v["transport"]); c.no_relay(w); c.clean(w, pid)


@scenario()
def preview_and_doctor_change_nothing(w, c):
    w.no_multicast(); pid = w.node(D(w, FAST)); w.own(FAST); w.node(D(w, FAST), name="viewer", who=w.ws)
    v = w.ros("connect", "robot"); c.state(v, "connected"); before = (w.files(), w.home())
    prof = lambda: json.loads(w.on(w.ws, "cat ~/.local/state/lablink/ros/lab+robot/profile.json").stdout)
    keep = {k: x for k, x in prof().items() if k not in ("history", "checked_ms", "retry", "verified")}
    pv = w.ros("connect", "robot", "--preview"); c.ok("shows the files", pv["proposals"] and pv["proposals"][0]["files"], pv)
    c.ok("names what must be restarted", any(r["name"] == "viewer" for r in pv["proposals"][0]["restart"]), pv["proposals"][0]["restart"])
    w.ros("doctor", "robot")
    c.ok("files as before", (w.files(), w.home()) == before)
    c.ok("connection as before", {k: x for k, x in prof().items() if k in keep} == keep); c.clean(w, pid)


@scenario()
def firewall_rule_is_kept_named_and_rolled_back(w, c):
    pid = w.node(D(w, FAST)); w.own(FAST); rules = lambda: w.on(w.ws, "ufw show added", root=True).stdout
    v = w.ros("connect", "robot"); c.used(w, v, "direct"); w.ufw(); before = rules()
    v = w.ros("connect", "robot", "--mode", "dds", "--allow", "firewall"); c.state(v, "connected"); c.used(w, v, "managed-dds"); rule = rules()
    c.ok("one rule was added", rule != before)
    # Again: now the user's own environment gets through the same rule.
    v = w.ros("connect", "robot"); c.state(v, "connected"); c.used(w, v, "native-dds")
    c.ok("the rule is kept, and named", rules() == rule and "allow UDP" in v["summary"], v["summary"]); c.works(w)
    v = w.ros("check", "robot"); c.state(v, "connected")
    w.ros("rollback", "robot"); c.ok("still there: the environment before rested on it, too", rules() == rule, rules())
    w.ros("disconnect", "robot"); c.ok("disconnect takes it away", rules() == before, rules()); c.no_relay(w); c.clean(w, pid)


@scenario()
def receive_buffer(w, c):
    """The system grants less than Cyclone DDS asks for. The doctor says so,
    on each side, with the command; it changes nothing, and DDS still works.
    Fast DDS is not affected. (Containers do not show the setting: a socket is
    asked. The value is the one of the computer these tests run on.)"""
    # A stray socket.py where the probe starts must not be run.
    for x in (w.ws, w.rb):
        w.on(x, "echo 'open(\"/tmp/stray\", \"w\")' > ~/socket.py; cp ~/socket.py /tmp/")
    ask = "cd / && python3 -I -c 'import socket as s; k = s.socket(2, 2); k.setsockopt(1, 8, 1 << 26); print(k.getsockopt(1, 8) // 2)'"
    have = int(w.on(w.rb, ask).stdout); c.ok("this computer has the default to test with", have < 1 << 20, have)
    pid = w.node(D(w, CYC)); w.own(CYC); before = w.home()
    d = w.ros("doctor", "robot"); c.ok("works, exit 0", d["_rc"] == 0 and d["native"]["works"], d["summary"])
    for side in ("here", "robot"):
        x = [(a, r) for a, r in zip(d["causes"], d["remedies"]) if a.get("finding") == "receive-buffer" and a["side"] == side]
        c.ok(f"named once on {side}, not as a failure", len(x) == 1 and not x[0][0]["blocking"], d["causes"])
        a, r = x[0]; c.ok("with what was measured", str(have) in a["evidence"][0] and "lost to a full buffer" in a["evidence"][1], a["evidence"])
        c.ok("with the command, for a person to run", "net.core.rmem_max=1048576" in r["what"] and not r["automatic"] and r["permission"] is None and r["restart"] == side, r)
    t = w.ll("ros", "doctor", "robot").stdout; c.ok("readable, too", "too small for large" in t and "sysctl" in t, t[-1500:])
    c.ok("no stray Python file was run", all(w.on(x, "ls /tmp/stray", check=False).returncode for x in (w.ws, w.rb)))
    c.ok("nothing was changed", int(w.on(w.rb, ask).stdout) == have and w.home() == before and "env.sh" not in w.files())
    c.no_relay(w); c.clean(w, pid); w.on(w.rb, "pkill -f __node:=robot_talker"); time.sleep(0.5)
    pid = w.node(D(w, FAST)); w.on(w.ws, "sed -i '/RMW_IMPLEMENTATION/d' ~/.bashrc; echo 'export RMW_IMPLEMENTATION=rmw_fastrtps_cpp' >> ~/.bashrc")
    d = w.ros("doctor", "robot"); c.ok("not named with Fast DDS", not any("receive-buffer" in (a.get("finding") or "") for a in d["causes"]), d["causes"]); c.clean(w, pid)


@scenario()
def own_discovery_server(w, c):
    """The user already reaches the robot's discovery server, under its real
    address; the robot calls it 127.0.0.1."""
    w.no_multicast()
    w.on(w.rb, "exec bash -c '. /opt/ros/humble/setup.bash; exec fastdds discovery -i 0 -l 0.0.0.0 -p 11811 >/tmp/ds.log 2>&1'", detach=True)
    time.sleep(2); pid = w.node(D(w, FAST, "ROS_DISCOVERY_SERVER=127.0.0.1:11811"))
    w.own(FAST, f"export ROS_DISCOVERY_SERVER={w.sub}.3:11811"); before = w.home()
    d = w.ros("doctor", "robot"); c.ok("doctor: native works", d["_rc"] == 0 and d["native"]["works"], d["native"])
    v = w.ros("connect", "robot", "--mode", "dds"); c.used(w, v, "native-dds"); c.ok("nothing of the user's changed", w.home() == before)
    c.no_relay(w); w.on(w.rb, "pkill -f 'fast.*discovery'", check=False); c.clean(w, pid)


@scenario()
def local_failure(w, c):
    """This computer's ROS programs do not even reach each other."""
    pid = w.node(D(w, CYC)); w.own(CYC); w.block(w.ws, "-A INPUT -p udp -j DROP")
    d = w.ros("doctor", "robot"); c.finding(d, "local-ros-failure", "here")
    c.ok("not blamed on the robot", not any(x.get("finding") == "local-ros-failure" and x["side"] == "robot" for x in d["causes"]), d["causes"])
    v = w.ros("connect", "robot", "--mode", "dds"); c.used(w, v, None); c.no_relay(w); c.clean(w, pid)


@scenario()
def switching_commands(w, c):
    """Commands flow by relay, the transport changes to DDS and back. The old
    publisher keeps running. No command may arrive twice, or late."""
    w.on(w.rb, f"exec env {D(w, FAST)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /t/talk.py --ros-args -r __node:=robot_talker >>/tmp/cmd.log 2>&1'", detach=True)
    time.sleep(3); pid = w.pid(); w.own(FAST)
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/cmd"); c.used(w, v, "relay", bridge=True)
    say = lambda tag, s: w.on(w.ws, f"/ll/lablink ros exec robot -- python3 /t/command.py {tag} {s} >/tmp/{tag}.log 2>&1", detach=True)
    say("a", 60); time.sleep(5); t = time.time()
    v = w.ros("connect", "robot", "--mode", "dds", "--send", "none"); c.state(v, "connected"); c.used(w, v, "native-dds")
    c.relay_ended_first(w, t); say("b", 45); time.sleep(6)
    v = w.ros("connect", "robot", "--mode", "relay", "--allow", "relay", "--send", "/cmd"); c.used(w, v, "relay", bridge=True)
    say("c", 8); time.sleep(12)
    rows = [l.split() for l in w.on(w.rb, "grep ^CMD /tmp/cmd.log").stdout.splitlines()]
    ids = [r[1] for r in rows]; late = [(r[1], (int(r[3]) - int(r[2])) / 1e9) for r in rows if int(r[3]) - int(r[2]) > 1e9]
    by = {t: sum(i.startswith(t) for i in ids) for t in "abc"}
    c.ok("commands arrived over each transport", all(n > 20 for n in by.values()), by)
    c.ok("none arrived twice", len(ids) == len(set(ids)), len(ids) - len(set(ids)))
    c.ok("none arrived more than 1 s late", not late, late[:5])
    print("  commands", by, "max delay", round(max((int(r[3]) - int(r[2])) / 1e6 for r in rows), 1), "ms", flush=True); c.clean(w, pid)


@scenario()
def settings_global_and_device(w, c):
    pid = w.node(D(w, FAST)); w.own(FAST)
    w.ros("mode", "dds"); v = w.ros("connect", "robot"); c.used(w, v, "native-dds"); c.ok("from the global setting", v["transport"]["source"] == "global", v["transport"])
    w.ros("mode", "direct", "--device", "robot"); s = w.ros("status", "robot")["connections"][0]
    c.ok("a connection of another kind is not used", s["transport"]["effective"] is None and s["state"] == "action-required", s["summary"])
    v = w.ros("connect", "robot"); c.used(w, v, "direct"); c.ok("from the device setting", v["transport"]["source"] == "device", v["transport"])
    v = w.ros("connect", "robot", "--mode", "auto"); c.used(w, v, "native-dds"); c.ok("the connection's own wins", v["transport"]["source"] == "connection", v["transport"])
    w.on(w.ws, "echo '{' > ~/.local/state/lablink/ros/transport.json")
    r = w.ll("ros", "connect", "robot", "--json", check=False); c.ok("a damaged setting is an error, not a guess", r.returncode == 1 and "damaged" in r.stdout + r.stderr, r.stdout[-300:])
    c.no_relay(w); c.clean(w, pid)


@scenario()
def auto_selection(w, c):
    pid = w.node(D(w, FAST)); w.own(FAST)
    v = w.ros("connect", "robot", "--mode", "auto"); c.used(w, v, "native-dds")
    w.no_multicast(); v = w.ros("connect", "robot"); c.used(w, v, "managed-dds"); c.no_relay(w)
    w.isolate()
    v = w.ros("connect", "robot"); c.ok("the relay needs permission", any(n["permission"] == "relay" for n in v["needs"]), v["needs"]); c.no_relay(w)
    v = w.ros("connect", "robot", "--allow", "relay"); c.used(w, v, "relay", bridge=True)
    for x in (w.ws, w.rb):
        w.on(x, "iptables -F", root=True)
    time.sleep(25); s = w.ros("status", "robot")["connections"][0]["transport"]
    c.ok("does not change by itself", s["effective"] == "relay", s)
    v = w.ros("connect", "robot"); c.used(w, v, "native-dds"); w.relays(forget=True); time.sleep(4); c.no_relay(w); c.clean(w, pid)


@scenario()
def identity_mismatch_every_mode(w, c):
    pid = w.node(D(w)); w.own()
    w.on(w.rb, "rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null; pkill -o sshd; sleep 0.3; /usr/sbin/sshd", root=True)
    for a in (["connect", "robot", "--mode", m] for m in ("dds", "direct", "relay", "auto")):
        r = w.ll("ros", *a, "--allow", "relay", "--json", check=False); c.ok(f"{a[-1]} refused for its identity", r.returncode in (1, 5, 6) and re.search("host key|identity|mismatch", r.stdout + r.stderr, re.I), (r.returncode, r.stdout[-300:], r.stderr[-200:]))
    r = w.ll("ros", "doctor", "robot", "--json", check=False); c.ok("doctor refused for its identity", r.returncode in (1, 5, 6) and re.search("host key|identity|mismatch", r.stdout + r.stderr, re.I), (r.returncode, r.stdout[-300:]))
    c.ok("no program ran on the robot", not w.seen("probe", 0), w.seen("probe", 0)[:2])
    c.no_relay(w); c.clean(w, pid)


@scenario()
def older_versions_read_it(w, c):
    """Forward and back between versions, with each kind of connection."""
    c.ok("there are older versions to test (--old)", OLD)
    pid = w.node(D(w, FAST)); w.own(FAST)
    for m in ("dds", "direct"):
        v = w.ros("connect", "robot", "--mode", m); c.state(v, "connected")
        for i, _ in enumerate(OLD):
            r = w.on(w.ws, f"/old{i}/lablink ros status --json", check=False)
            j = json.loads(r.stdout or "{}"); c.ok(f"older version {i} reads a {m} connection", j.get("connections") and not j.get("errors"), r.stdout[-300:])
            # Going back replaces both programs; an old one refuses another's daemon.
            w.on(w.ws, f"pkill lablinkd; sleep 0.5; (setsid /old{i}/lablinkd --no-mdns --no-color >~/daemon-old.log 2>&1 &); for i in $(seq 60); do /old{i}/lablink status robot >/dev/null 2>&1 && break; sleep 0.5; done")
            r = w.on(w.ws, f"/old{i}/lablink ros connect robot --json", check=False)
            c.ok(f"older version {i} connects", json.loads(r.stdout or "{}").get("state") == "connected", r.stdout[-300:])
            w.daemon()
            s = w.ros("status", "robot")["connections"][0]; c.ok("and this one reads that", s["state"] in ("connected", "action-required"), s["summary"])
    c.clean(w, pid)


def run_one(name, idx, bins):
    f, kw = SCEN[name]; c, t = Case(), time.time()
    try:
        with World(name.replace("_", "-")[:30], idx, bins=bins, **kw) as w:
            if name.startswith("older"):
                for i, o in enumerate(OLD):
                    H.sh("docker", "cp", "-q", "-L", o, f"{w.ws}:/old{i}")
            try:
                f(w, c)
            except Exception:
                import traceback; traceback.print_exc(); raise
    except Exception as e:
        c.ok("scenario ran", False, f"{type(e).__name__}: {e}")
    return name, c.rows, time.time() - t


def main():
    a = argparse.ArgumentParser(); a.add_argument("scenarios", nargs="*"); a.add_argument("--bin", default=str(H.ROOT / "target/debug"))
    a.add_argument("--old", action="append", default=[]); a.add_argument("--jobs", type=int, default=4); a.add_argument("--json"); a.add_argument("--list", action="store_true")
    a = a.parse_args(); OLD.extend(a.old)
    if a.list:
        print("\n".join(SCEN)); return 0
    order, bad, out = list(SCEN), 0, {}
    names = a.scenarios or order
    if not OLD and "older_versions_read_it" in names:
        # Nothing to compare with is no failure, and no success either.
        names = [n for n in names if n != "older_versions_read_it"]
        print("SKIP  older_versions_read_it  (needs an older version: --old DIR)", flush=True)
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for fu in cf.as_completed([ex.submit(run_one, n, 150 + order.index(n), a.bin) for n in names]):
            n, rows, dt = fu.result(); fails = [r for r in rows if not r[1]]; bad += bool(fails)
            out[n] = {"passed": not fails, "seconds": round(dt, 1), "checks": rows}
            print(f"{'PASS' if not fails else 'FAIL'}  {n}  ({len(rows) - len(fails)}/{len(rows)}, {dt:.0f} s)", flush=True)
            for x, _, d in fails:
                print(f"      {x}: {d}", flush=True)
    print(f"{len(names) - bad}/{len(names)} scenarios passed")
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
