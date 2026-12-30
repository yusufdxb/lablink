#!/usr/bin/env python3
"""F8 and F9, live: this computer's own ROS, with whatever its user has
installed for themselves, against a simulated robot in a container.

  reconnect.py BIN_DIR [--distro humble] [--cycles 5] [--out FILE.jsonl]

BIN_DIR holds `lablink` and `lablinkd`. Config, state, home and socket are
temporary; the installed LabLink is not touched.

F8  A `cryptography` in the user's own packages and an active virtual
    environment with another `python3` must not reach LabLink's ROS tools.
    Both are made here, so the test does not depend on this computer.
    The user's own programs must still see them.
F9  After every connect, disconnect and change of the transport, plain
    `ros2 topic list -t` shows exactly the robot's topics with their types.
    An empty or partial list is a failure, and so is an old one."""
import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("bin")
ap.add_argument("--distro", default="humble")
ap.add_argument("--cycles", type=int, default=5)
ap.add_argument("--out")
A = ap.parse_args()
BIN = Path(A.bin).resolve()
NET, IP, C, DOMAIN = "llrec", "172.29.77.11", "llrec-robot", 88
CYC = "rmw_cyclonedds_cpp"
D = Path(tempfile.mkdtemp(prefix="lablink-reconnect-"))
HOME, VENV = D / "home", D / "venv"
BASE = {"/beacon": "std_msgs/msg/String", "/scan": "sensor_msgs/msg/LaserScan"}
HOUSE = {"/rosout", "/parameter_events"}
RELAY = ("--allow", "relay", "--for", "20m")
GONE_S = 2.0  # a helper that lives longer after a disconnect is a failure
bad = 0
# Only what a login has, plus the two things that broke Humble's `ros2 security`.
ENV = dict(PATH=f"{VENV}/bin:/usr/bin:/bin", HOME=str(HOME), USER=os.environ.get("USER", "user"),
           VIRTUAL_ENV=str(VENV), PYTHONUSERBASE=str(HOME / ".local"),
           LABLINK_CONFIG=str(D / "config.yaml"), LABLINK_STATE_DIR=str(D / "state"),
           LABLINK_SOCKET=str(D / "d.sock"), XDG_RUNTIME_DIR=str(D / "run"))


def sh(*a, check=True, timeout=90, **k):
    r = subprocess.run([str(x) for x in a], capture_output=True, text=True, timeout=timeout,
                       stdin=subprocess.DEVNULL, **k)
    if check and r.returncode:
        raise RuntimeError(f"{a[:4]}: rc {r.returncode}: {(r.stdout + r.stderr)[-600:]}")
    return r


def put(case, ok, **v):
    global bad
    bad += not ok
    print("PASS" if ok else "FAIL", case, json.dumps(v, default=str)[:420], flush=True)
    if A.out:
        with open(A.out, "a") as f:
            f.write(json.dumps(dict(case=case, ok=bool(ok), **v), default=str) + "\n")


def robot(cmd, detach=False):
    return sh("docker", "exec", *(["-d"] if detach else []), "-u", "lab",
              "-e", f"ROS_DOMAIN_ID={DOMAIN}", "-e", f"RMW_IMPLEMENTATION={CYC}", C,
              "bash", "-c", f". /opt/ros/{A.distro}/setup.bash; {cmd}", check=False)


def publish(topic, kind):
    robot(f"exec ros2 topic pub -r 10 {topic} {kind} >/dev/null 2>&1", detach=True)


def unpublish(topic):
    robot(f"pkill -INT -f 'topic pub -r 10 [{topic[0]}]{topic[1:]} '")


def ll(*a, t=150):
    return sh(BIN / "lablink", *a, check=False, timeout=t, env=ENV)


def topics():
    """What a person sees who types it: no --no-daemon, no --spin-time."""
    r = ll("ros", "exec", "robot", "--", "ros2", "topic", "list", "-t")
    got = {}
    for line in r.stdout.splitlines():
        if line.startswith("/") and line.endswith("]"):
            name, kind = line[:-1].split(" [", 1)
            if name not in HOUSE and not name.startswith("/lablink_"):
                got[name] = kind
    return got, (r.stdout + r.stderr)[-300:]


def shows(case, want, within=0.0):
    """`within`: how long a change on the robot may take to be seen. After a
    connect there is no such time: the first list has to be right."""
    assert want, "a test that expects no topic proves nothing"
    t, n = time.time(), 0
    while True:
        got, raw = topics()
        n += 1
        if got == want or time.time() - t > within:
            break
    more = {} if got == want else dict(want=want, raw=raw)
    put(case, got == want, lists=n, seconds=round(time.time() - t, 1), got=got, **more)


def connect(mode, *a):
    r = ll("ros", "connect", "robot", "--mode", mode, *a, "--json")
    try:
        v = json.loads(r.stdout)
    except ValueError:
        v = dict(summary=(r.stdout + r.stderr)[-400:])
    how = (v.get("transport") or {}).get("effective")
    return r.returncode in (0, 10), how, v.get("summary", "")[:260]


def helpers():
    """`ros2` helpers that belong to this test's home."""
    v = []
    for p in Path("/proc").glob("[0-9]*"):
        try:
            if b"ros2-daemon" in (p / "cmdline").read_bytes() and str(D).encode() in (p / "environ").read_bytes():
                v.append(p.name)
        except OSError:
            pass
    return v


def contaminate():
    (D / "state").mkdir(mode=0o700)
    (D / "run").mkdir(mode=0o700)
    (HOME / ".ssh").mkdir(parents=True, mode=0o700)
    (VENV / "bin").mkdir(parents=True)
    ver = sh("/usr/bin/python3", "-c", "import sys; print('python%d.%d' % sys.version_info[:2])").stdout.strip()
    site = HOME / f".local/lib/{ver}/site-packages"
    for m in ("cryptography", "lxml"):
        (site / m).mkdir(parents=True)
        (site / m / "__init__.py").write_text(f"raise ImportError('the user has another {m}')\n")
    (site / "only_mine.py").write_text("X = 1\n")
    (VENV / "bin/python3").write_text("#!/bin/sh\necho 'no ROS in this virtual environment' >&2\nexit 9\n")
    os.chmod(VENV / "bin/python3", 0o755)
    r = sh("bash", "-c", f". /opt/ros/{A.distro}/setup.bash; ros2 security create_keystore {D}/k",
           check=False, env=dict(ENV, PATH="/usr/bin:/bin"))
    put("the contamination is real: `ros2 security` alone fails", not (D / "k/enclaves").exists(),
        says=(r.stdout + r.stderr)[-160:])


def start():
    sh("docker", "rm", "-f", C, check=False)
    sh("docker", "network", "rm", NET, check=False)
    sh("docker", "network", "create", "--subnet", "172.29.77.0/24", NET)
    key = HOME / ".ssh/id_ed25519"
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    sh("docker", "run", "-d", "--init", "--name", C, "--hostname", "robot", "--network", NET, "--ip", IP,
       "--shm-size", "256m", f"lablink-ros-harness:{A.distro}", "bash", "-c",
       "mkdir -p /run/sshd; ssh-keygen -A >/dev/null 2>&1; exec /usr/sbin/sshd -D -e")
    time.sleep(1.5)
    pub = shlex.quote(Path(f"{key}.pub").read_text().strip())
    sh("docker", "exec", C, "bash", "-c",
       "install -d -o lab -g lab -m 700 /home/lab/.ssh && cd /home/lab && "
       f"echo {pub} > .ssh/authorized_keys && chown lab:lab .ssh/authorized_keys && chmod 600 .ssh/authorized_keys && "
       f"printf 'export ROS_DOMAIN_ID={DOMAIN} RMW_IMPLEMENTATION={CYC}\\n' > .bashrc")
    fp = sh("docker", "exec", C, "sh", "-c", "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
    for t, k in BASE.items():
        publish(t, k)
    f = D / "config.yaml"
    f.write_text("sites:\n  - id: lab\n    name: Lab\n    networks: [{name: lan, cidr: 172.29.77.0/24, active_scan: false}]\n"
                 f"    devices:\n      - {{name: robot, usernames: [lab], expected_ips: [\"{IP}\"], host_key_fingerprints: [\"{fp}\"]}}\n")
    os.chmod(f, 0o600)
    # ssh looks up the account's home itself, so the key comes from an agent.
    a = sh("ssh-agent", "-s").stdout
    ENV["SSH_AUTH_SOCK"] = a.split("SSH_AUTH_SOCK=")[1].split(";")[0]
    sh("ssh-add", key, env=ENV)
    d = subprocess.Popen([str(BIN / "lablinkd"), "--no-mdns", "--no-color"], env=ENV, stdin=subprocess.DEVNULL,
                         stdout=open(D / "daemon.log", "w"), stderr=subprocess.STDOUT)
    t = time.time()
    while time.time() - t < 30 and "GREEN" not in ll("status").stdout:
        time.sleep(0.5)
    put("the robot is green", "GREEN" in ll("status").stdout)
    return d, a.split("SSH_AGENT_PID=")[1].split(";")[0]


def run():
    for i in range(1, A.cycles + 1):
        ok, how, why = connect("relay", *RELAY)
        put(f"F8 connect {i}: a relay in a contaminated environment", ok and how == "relay", effective=how, summary=why)
        shows(f"F9 connect {i}: the first list", BASE)
        shows(f"F9 connect {i}: the second list", BASE)
        if i == 1:
            r = ll("ros", "exec", "robot", "--", "/usr/bin/python3", "-c",
                   "import only_mine, os; print(only_mine.X, os.environ.get('VIRTUAL_ENV'), os.environ.get('PYTHONNOUSERSITE'))")
            put("F8 the user's own programs keep the user's packages", r.stdout.split() == ["1", str(VENV), "None"],
                out=(r.stdout + r.stderr)[-200:])
            late = {**BASE, "/late": "geometry_msgs/msg/Twist"}
            publish("/late", late["/late"])
            shows("F9 a topic that starts is seen", late, within=20)
            unpublish("/late")
            shows("F9 a topic that ends is gone", BASE, within=30)
            unpublish("/scan")
            shows("F9 a publisher that stops is gone", {"/beacon": BASE["/beacon"]}, within=30)
            publish("/scan", BASE["/scan"])
            shows("F9 and is seen when it is back", BASE, within=30)
        if i % 2:
            r = ll("ros", "disconnect", "robot")
            # `ros2 daemon stop` returns when the helper answers no more; its
            # process ends a moment later (0.12 s at most in 21 tries).
            t0 = time.monotonic()
            while helpers() and time.monotonic() - t0 < GONE_S:
                time.sleep(0.02)
            took, left = round(time.monotonic() - t0, 2), helpers()
            put(f"F9 disconnect {i}: no helper with old keys is left", r.returncode == 0 and not left, left=left, seconds=took)
    for i in (1, 2):
        ok, how, why = connect("dds")
        put(f"to DDS {i}", ok and how in ("managed-dds", "native-dds"), effective=how, summary=why)
        shows(f"F9 over DDS {i}: the first list", BASE)
        ok, how, why = connect("relay", *RELAY)
        put(f"back to the relay {i}", ok and how == "relay", effective=how, summary=why)
        shows(f"F9 over the relay {i}: the first list", BASE)
    # A helper with another graph in the very domain the relay uses.
    v = json.loads(ll("ros", "status", "robot", "--json").stdout)["connections"][0]
    ll("ros", "disconnect", "robot")
    sh("bash", "-c", f". /opt/ros/{A.distro}/setup.bash; ros2 daemon start", check=False,
       env=dict(ENV, PATH="/usr/bin:/bin", ROS_DOMAIN_ID=str(v["environment"]["domain"]), PYTHONNOUSERSITE="1"))
    had = helpers()
    ok, how, why = connect("relay", *RELAY)
    put("a helper of another graph was there and is gone", ok and len(had) == 1 and had[0] not in helpers(), had=had)
    shows("F9 in spite of it: the first list", BASE)
    r = ll("ros", "disconnect", "robot")
    time.sleep(1)
    there = robot("ps -eo args").stdout.count("lablink-ros-relay")
    put("nothing is left on either side", r.returncode == 0 and not helpers() and there == 0, left=helpers(), robot=there)


daemon = agent = None
try:
    contaminate()
    daemon, agent = start()
    run()
finally:
    if daemon:
        daemon.terminate()
        daemon.wait(20)
    if agent:
        subprocess.run(["kill", agent])
    sh("docker", "rm", "-f", C, check=False)
    sh("docker", "network", "rm", NET, check=False)
    if bad and (D / "daemon.log").exists():
        print("daemon log:", (D / "daemon.log").read_text()[-1500:])
    shutil.rmtree(D, ignore_errors=True)
print("not ok:", bad)
sys.exit(bool(bad))
