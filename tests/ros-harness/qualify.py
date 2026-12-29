"""The qualification of realhw.py: each part is one thing LabLink must do on
its own. Times are wall clock as a user of the command line sees them."""
import json
import statistics
import threading
import time
from pathlib import Path

from realhw import CYC, FAST, FWD, UNIT, sh

GRANT = ("--allow", "relay", "--send", "/from_ws", "--topic", "/chatter")
works = lambda rc, c: rc in (0, 10)


def own_relays(r):
    """Containers of this run (they mount its state); others may exist."""
    ids = sh("docker", "ps", "-q", "--filter", "label=lablink.ros=1").stdout.split()
    at = [sh("docker", "inspect", i, "--format", "{{range .Mounts}}{{.Source}} {{end}}", check=False).stdout for i in ids]
    return [i for i, m in zip(ids, at) if str(r.dir) in m]


def diagnose(r, S):
    """SSH works, topics do not: named, not hidden, and nothing done unasked."""
    pid = r.node()
    v = r.ros("check", "robot"); codes = {c["code"] for c in v["causes"] if c["blocking"]}
    r.ok("SSH is up while ROS is not connected", r.ll("status", "robot").returncode == 0 and v["state"] not in ("connected", "limited"), v["state"])
    r.ok("names the missing network path", "no-route" in codes, codes)
    r.ok("names the robot's localhost-only discovery", "discovery-range" in codes, codes)
    r.ok("names the domain mismatch", "domain-mismatch" in codes, codes)
    v = r.ros("connect", "robot")
    r.ok("does nothing without permission", v["state"] == "action-required" and v["_rc"] == 7 and all(a["result"] == "not-allowed" for a in v["attempts"]), v["attempts"])
    r.ok("no process left on the robot", not r.remote("pgrep -u $(id -u) -af '_lablink_|lablink_probe' | grep -v pgrep; true").strip())
    r.ok("robot node untouched", r.pid() == pid)


def connect(r, S, n=5):
    """Repeated from nothing: success rate and time to a verified connection."""
    pid, took, good = r.pid(), [], 0
    for i in range(n):
        r.ll("ros", "disconnect", "robot")
        v = r.ros("connect", "robot", *GRANT)
        took.append(v["_s"]); rc, _ = r.status(); good += v["_rc"] == 10 and rc == 10
        if v["_rc"] != 10 or rc != 10:
            r.note("connect failed", state=v["state"], summary=v["summary"], err=v["_err"], status=rc)
    S["connect"] = dict(runs=n, verified=good, seconds=took, median_s=statistics.median(took))
    r.ok(f"connected and still up afterwards {good}/{n}", good == n); r.note("time to verified", **S["connect"])
    e = v["environment"]
    r.ok("through the isolated Jazzy environment", e["distro"] == "jazzy" and e["runtime"]["kind"] == "container" and e["relay"], e)
    r.ok("says that it is limited to topics", v["state"] == "limited" and "topics only" in v["summary"], v["summary"])
    r.both_ways("after connect"); r.ok("robot node untouched", r.pid() == pid)
    r.ok("topics not named are not carried to the robot", not_carried(r))


def not_carried(r):
    r.ll("ros", "exec", "robot", "--", "timeout", "6", "ros2", "topic", "pub", "-t", "10", "-r", "5", "/unnamed_topic", "std_msgs/msg/String", "{data: x}")
    r.remote("true")
    return "/unnamed_topic" not in robot_topics(r)


def robot_topics(r):
    return r.remote(f". /opt/ros/jazzy/setup.bash; ROS_LOG_DIR={r.a.workspace}/log ROS_DOMAIN_ID={r.domain} ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST timeout 15 ros2 topic list --no-daemon --spin-time 3 2>/dev/null; true")


def discovery_failures(r, S):
    """The robot's side changes under a working connection; the daemon must
    notice and repair without a command."""
    out = S["repair"] = []
    r.ll("ros", "policy", "robot", "--allow", "relay", "--interval", "60")
    for name, rmw, dom in (("robot moved to another domain", FAST, 127), ("robot switched to Cyclone DDS", CYC, 127),
                           ("both changed back", FAST, 126)):
        t = time.time(); r.node(rmw, dom)
        # Mixed DDS vendors of one distribution still talk, so a changed
        # middleware may need no repair: what counts is a check that saw the
        # node as it is now, and its messages.
        dt, c = r.wait(lambda rc, c: works(rc, c) and c["ends"]["domain"] == dom and c["checked_ms"] > (t + 3) * 1000, 330)
        got, s, e = r.receive() if dt is not None else (0, 0, "")
        out.append(dict(fault=name, repaired=dt is not None and got == 20, seconds=dt, messages=got))
        r.ok(f"{name}: repaired by the daemon and messages flow", dt is not None and got == 20, (c["summary"], got, e)); r.note(name, seconds=dt)


def interruptions(r, S):
    out = S["recovery"] = []
    pid = r.pid()

    def fault(name, begin, end, hold, limit=150):
        ok0, _ = r.wait(works, 90)
        n0 = r.status()[1]["relay"]["restarts"]
        begin(); t = time.time()
        down, _ = r.wait(lambda rc, c: not works(rc, c), min(hold, 40)) if hold > 20 else (None, None)
        time.sleep(max(0, hold - (time.time() - t))); end()
        # Without an outage of its own, a fault shows as another start.
        again = (lambda c: c["relay"]["since_ms"] > t * 1000) if not hold else (lambda c: True)
        up, c = r.wait(lambda rc, c: works(rc, c) and (c["relay"] or {}).get("up") and again(c), limit)
        got, _, e = r.receive() if up is not None else (0, 0, "")
        row = dict(fault=name, outage_s=hold, noticed_after_s=down, recovered_after_s=up, messages=got, relay_restarts=(c["relay"] or {}).get("restarts", 0) - n0)
        out.append(row); r.note("interruption", **row)
        r.ok(f"{name}: recovered by itself and messages flow", up is not None and got == 20, (c["summary"], e))
        if hold > 20:
            r.ok(f"{name}: not shown as working meanwhile", down is not None)
    D = lambda *a: (lambda: sh("docker", *a, check=False))
    nothing = lambda: None
    fault("path frozen 5 s", D("pause", FWD), D("unpause", FWD), 5)
    for i in range(3):
        fault(f"path frozen 30 s (#{i + 1})", D("pause", FWD), D("unpause", FWD), 30)
    fault("path frozen 120 s", D("pause", FWD), D("unpause", FWD), 120, 200)
    fault("connections reset, path gone 25 s", D("rm", "-f", FWD), r.forwarder, 25)
    fault("ssh session killed", lambda: r.remote("pkill -u $(id -u) -f '^python3 -c .*_lablink_relay_'; true"), nothing, 0)
    fault("local relay container killed", lambda: sh("bash", "-c", "docker ps -q --filter name=lablink-ros-relay | xargs -r docker kill", check=False), nothing, 0)

    def restart():
        sh("systemctl", "--user", "stop", UNIT, check=False); r.daemon()
    fault("LabLink daemon restarted", restart, nothing, 0)
    n = [x["recovered_after_s"] for x in out if x["recovered_after_s"] is not None]
    S["recovery_success"] = f"{len(n)}/{len(out)}"
    r.ok("robot node untouched through all of it", r.pid() == pid)
    r.both_ways("after all interruptions")


def one_relay_at_a_time(r, S):
    time.sleep(12)
    a = r.remote("pgrep -u $(id -u) -fc '^python3 -c .*_lablink_relay_'; true").strip()
    b = sh("docker", "ps", "-q", "--filter", "name=lablink-ros-relay").stdout.split()
    r.ok("exactly one relay process on the robot and one here", a == "1" and len(b) == 1, (a, b))


def authorization(r, S):
    pid = r.pid(); r.wait(works, 90)
    v = r.ros("policy", "robot", "--allow", "relay", "--for", "20s"); t = time.time()
    r.ok("a permission with an end is stored", "relay" in v["policy"]["until"], v["policy"])
    dt, c = r.wait(lambda rc, c: rc == 7, 40)
    r.ok("the connection ends with its permission", dt is not None, c["summary"]); r.note("shown as expired", after_s=dt)
    left = None
    for _ in range(20):
        left = r.remote("pgrep -u $(id -u) -fc '^python3 -c .*_lablink_relay_'; true").strip()
        here = own_relays(r)
        if left == "0" and not here:
            break
        time.sleep(1)
    S["expiry"] = dict(granted_s=20, shown_after_s=dt, processes_gone_after_s=round(time.time() - t, 1))
    r.ok("no relay process remains on either machine", left == "0" and not here, (left, here)); r.note("expiry", **S["expiry"])
    time.sleep(15); rc, c = r.status()
    r.ok("the daemon does not start it again", rc == 7 and not own_relays(r), (rc, c["summary"]))
    v = r.ros("connect", "robot"); r.ok("a plain connect does not revive it", v["_rc"] == 7, v["state"])
    v = r.ros("connect", "robot", "--allow", "relay", "--for", "2h"); r.ok("a new permission does", v["_rc"] == 10, v["summary"])
    r.ok("robot node untouched", r.pid() == pid)


def resources(r, S):
    """Overhead at rest, in use and while checking; the unit's limits hold."""
    r.wait(works, 90); peak = {"tasks": 0, "mem": 0}; stop = []

    def watch():
        while not stop:
            p = r.props(); peak["tasks"] = max(peak["tasks"], int(p.get("TasksCurrent", 0))); peak["mem"] = max(peak["mem"], int(p.get("MemoryCurrent", 0)))
            time.sleep(0.3)
    th = threading.Thread(target=watch); th.start()

    def window(s):
        p0, c0 = r.props(), r.status()[1]["relay"]; q0 = robot_cpu(r); t = time.time(); time.sleep(s)
        p1, c1 = r.props(), r.status()[1]["relay"]; q1 = robot_cpu(r); dt = time.time() - t
        return dict(daemon_cpu_pct=round((int(p1["CPUUsageNSec"]) - int(p0["CPUUsageNSec"])) / dt / 1e7, 2),
                    robot_relay_cpu_pct=round((q1[0] - q0[0]) / dt * 100, 2), robot_relay_rss_mb=q1[1],
                    kbit_s=round((c1["bytes_in"] + c1["bytes_out"] - c0["bytes_in"] - c0["bytes_out"]) * 8 / dt / 1000, 1),
                    rtt_ms=c1["rtt_ms"], tasks=int(p1["TasksCurrent"]), local_container=local(r))
    S["resources"] = dict(idle=window(30))
    ex = threading.Thread(target=lambda: r.receive(200, 60)); ex.start(); time.sleep(6)
    S["resources"]["topic_5hz"] = window(25); ex.join()
    for _ in range(2):
        r.ros("check", "robot")
    stop.append(1); th.join(); p = r.props()
    S["resources"]["peak"] = dict(tasks=peak["tasks"], tasks_max=int(p["TasksMax"]), memory_mb=round(int(p.get("MemoryPeak") or peak["mem"]) / 1e6, 1), restarts=int(p["NRestarts"]))
    for k, v in S["resources"].items():
        r.note("resources " + k, **v)
    r.ok("within the unit's task limit", peak["tasks"] < 128 and p["NRestarts"] == "0", peak)
    r.ok("runs without new privileges", p["NoNewPrivileges"] == "yes")
    log = sh("journalctl", "--user", "-u", UNIT, "--since", time.strftime("%F %T", time.localtime(r.t0)), "--no-pager", "-o", "cat").stdout
    (r.out / "daemon.log").write_text(log); r.ok("no panic or spawn failure in the daemon log", not any(w in log.lower() for w in ("panic", "resource temporarily", "cannot start a relay")))


def robot_cpu(r):
    o = r.remote("p=$(pgrep -u $(id -u) -f '^python3 -c .*_lablink_relay_' | head -1); [ -n \"$p\" ] && ps -o cputimes=,rss= -p $p && awk '{print $14+$15}' /proc/$p/stat; true").split()
    return (int(o[2]) / 100, round(int(o[1]) / 1024)) if len(o) == 3 else (0, 0)


def local(r):
    o = sh("bash", "-c", "docker ps -q --filter name=lablink-ros-relay | xargs -r docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}'", check=False).stdout.strip()
    return o


def teardown(r, S):
    pid = r.pid(); r.ok("disconnect", r.ros("disconnect", "robot")["removed"]); time.sleep(4)
    r.ok("nothing of LabLink left on the robot", not r.remote("pgrep -u $(id -u) -af '_lablink_|lablink_probe' | grep -v pgrep; ls -d ~/.local/state/lablink/ros-env 2>/dev/null; find /tmp -maxdepth 1 -user $(id -un) -newer " + r.a.workspace + "/node.py -name 'tmp.*'; true").strip())
    r.ok("nothing left here", not own_relays(r), own_relays(r))
    r.ok("robot node untouched", r.pid() == pid)


PARTS = [diagnose, connect, discovery_failures, interruptions, one_relay_at_a_time, authorization, resources, teardown]


def run(r, only):
    S = {"build": r.ll("version").stdout.strip(), "started": time.strftime("%F %T")}
    for f in PARTS:
        if only and f.__name__ not in only:
            continue
        print(f"== {f.__name__}", flush=True)
        try:
            f(r, S)
        except Exception as e:
            import traceback; traceback.print_exc(); r.ok(f"{f.__name__} ran", False, repr(e))
        (r.out / "summary.json").write_text(json.dumps(S, indent=1)); (r.out / "checks.json").write_text(json.dumps(r.rows, indent=1))
    bad = [x for x in r.rows if x.get("ok") is False]
    print(f"{sum(1 for x in r.rows if x.get('ok'))} checks passed, {len(bad)} failed"); return bool(bad)
