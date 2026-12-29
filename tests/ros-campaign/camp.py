"""Building blocks of the campaign: robots, clients, links and measurements.

Every machine is a container with a network namespace of its own on a private
bridge, inside one systemd slice with hard limits. A client is a complete
LabLink installation: its own lablinkd, configuration, state directory and SSH
key; it reaches the robot over OpenSSH with a pinned key. The robot replays
recorded GO2 sensor data (extract.py); nothing here can publish a command
topic, and the bridge leads to no real machine.

Isolated environments: LabLink starts containers on "the host network". Here
the host is the client container, so `shim/docker` in the client replaces the
network and IPC namespace with the client's own. LabLink itself is unchanged.
"""
import concurrent.futures as cf
import json
import os
import shlex
import subprocess
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = Path(os.environ.get("LLCAMP_WORK", Path.home() / ".cache/llcamp"))
SLICE = "llcamp.slice"
# LLCAMP_ID=1..9: scripts with different ids can run at the same time.
ID = int(os.environ.get("LLCAMP_ID") or 0)
PRE = f"llcamp{ID or ''}"
RUN = WORK / f"run{ID or ''}"
FAST, CYC = "rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"
UID = os.getuid()
TYPES = {
    "/utlidar/cloud": "sensor_msgs/msg/PointCloud2:stamped", "/lowstate": "unitree_go/msg/LowState",
    "/sportmodestate": "unitree_go/msg/SportModeState:stamped", "/utlidar/robot_odom": "nav_msgs/msg/Odometry:stamped",
    "/utlidar/imu": "sensor_msgs/msg/Imu:stamped", "/scan": "sensor_msgs/msg/LaserScan:stamped:be",
    "/camera/image_raw": "sensor_msgs/msg/Image:stamped",
    "/camera/hd": "sensor_msgs/msg/Image:stamped", "/camera/hd/compressed": "sensor_msgs/msg/CompressedImage:stamped",
}
STATE = ["/lowstate", "/sportmodestate", "/utlidar/robot_odom", "/utlidar/imu"]


def sh(*a, check=True, timeout=300, stdin=None, env=None):
    r = subprocess.run(a, capture_output=True, text=True, timeout=timeout, input=stdin, env=env)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(a)[:200]}: rc {r.returncode}: {r.stdout[-600:]}{r.stderr[-600:]}")
    return r


def budget(cpus, mem_gb):
    """Hard limits for everything the campaign starts, and a low weight so
    that other work on this computer always wins. LLCAMP_CPUS lowers them."""
    cpus = min(cpus, int(os.environ.get("LLCAMP_CPUS") or cpus))
    sh("sudo", "-n", "systemctl", "start", SLICE)
    sh("sudo", "-n", "systemctl", "set-property", "--runtime", SLICE, f"CPUQuota={cpus * 100}%", "CPUWeight=20",
       f"MemoryMax={mem_gb}G", "MemorySwapMax=0", "IOWeight=20", "TasksMax=20000")


def others_cores(sec=1.0):
    """CPU cores that everything outside the campaign uses right now."""
    def read():
        t = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
        return sum(t) - t[3] - t[4], stat_us(cg(SLICE)).get("usage_usec", 0), time.time()
    a = read(); time.sleep(sec); b = read()
    hz = os.sysconf("SC_CLK_TCK")
    return max(0.0, ((b[0] - a[0]) / hz - (b[1] - a[1]) / 1e6) / (b[2] - a[2]))


def memory_short():
    """This computer has little memory left, or is swapping right now."""
    def pages():
        return sum(int(l.split()[1]) for l in open("/proc/vmstat") if l.startswith(("pswpin ", "pswpout ")))
    free = next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemAvailable")) >> 20
    a = pages(); time.sleep(2); return free < 6 or (pages() - a) / 2 > 5000


def quiet(limit=int(os.environ.get("LLCAMP_QUIET") or 8), patience=6 * 3600):
    """Wait until other work leaves this computer enough free cores: it goes
    first, and a measurement under its load would say nothing. Returns the
    cores the others use."""
    t, told = time.time(), False
    while True:
        o = others_cores(2.0)
        if o <= limit and not memory_short():
            return round(o, 1)
        if time.time() - t > patience:
            raise RuntimeError(f"the computer stayed busy ({o:.0f} cores used by others)")
        if not told:
            print(f"      waiting: other work uses {o:.0f} cores, or most of the memory", flush=True); told = True
        time.sleep(15)


def cg(path):
    return Path("/sys/fs/cgroup") / path


def stat_us(p):
    try:
        return {k: int(v) for k, v in (l.split() for l in (p / "cpu.stat").read_text().splitlines())}
    except OSError:
        return {}


class Machine:
    def __init__(self, net, name, ip, image, cpus, mem, extra=()):
        self.name, self.ip, self.net = f"{PRE}-{name}", ip, net
        sh("docker", "rm", "-f", self.name, check=False)
        self.id = sh("docker", "run", "-d", "--rm", "--init", "--name", self.name, "--hostname", name, "--network", net.name, "--ip", ip,
                     "--cgroup-parent", SLICE, "--cap-add", "NET_ADMIN", "--cpus", str(cpus), "--memory", mem, "--ipc", "shareable",
                     "--shm-size", "512m", *extra, image, "sleep", "infinity").stdout.strip()
        self.cpus = cpus

    def on(self, cmd, root=False, check=True, timeout=300, detach=False, env=()):
        a = ["docker", "exec"] + (["-d"] if detach else []) + ["-u", "root" if root else "lab", "-e", "HOME=" + ("/root" if root else "/home/lab"), "-w", "/"]
        for e in env:
            a += ["-e", e]
        return sh(*a, self.name, "bash", "-c", cmd, check=check, timeout=timeout)

    def cgroup(self):
        return cg(SLICE) / f"docker-{self.id}.scope"

    def cpu(self):
        return stat_us(self.cgroup()).get("usage_usec", 0)

    def mem(self):
        try:
            return int((self.cgroup() / "memory.current").read_text())
        except OSError:
            return 0

    def bytes(self):
        """(received, sent) on the network interface."""
        for l in self.on("cat /proc/net/dev", check=False).stdout.splitlines():
            if "eth0:" in l:
                f = l.split(":")[1].split()
                return int(f[0]), int(f[8])
        return 0, 0

    def link(self, spec=None):
        """Shape what this machine sends, e.g. 'delay 5ms 2ms loss 1% rate 100mbit'."""
        self.on("tc qdisc del dev eth0 root 2>/dev/null; true", root=True)
        if spec:
            self.on(f"tc qdisc add dev eth0 root netem {spec} limit 20000", root=True)

    def close(self):
        sh("docker", "rm", "-f", self.name, check=False)


class Net:
    def __init__(self, name=PRE, prefix=f"10.{216 + ID}"):
        self.name, self.prefix = name, prefix
        sh("docker", "network", "rm", name, check=False)
        sh("docker", "network", "create", "--internal", "--subnet", f"{prefix}.0.0/22", "-o", "com.docker.network.bridge.name=br-" + name, name)

    def close(self):
        sh("docker", "network", "rm", self.name, check=False)


class Robot(Machine):
    """A simulated Orin on a GO2: Humble, Cyclone DDS, the recorded sensors."""

    def __init__(self, net, name="robot", n=10, distro="humble", rmw=CYC, domain=40, cpus=8, mem="6g", platform=None, image=None):
        super().__init__(net, name, f"{net.prefix}.0.{n}", image or f"lablink-ros-campaign:{distro}", cpus, mem,
                         ["-v", f"{WORK}:/w:ro", "-v", f"{HERE}:/camp:ro", "-v", f"{HERE.parent}/ros-harness:/h:ro"] + (["--platform", platform] if platform else []))
        self.short, self.distro, self.rmw, self.domain = name, distro, rmw, domain
        self.on("ssh-keygen -A >/dev/null; /usr/sbin/sshd", root=True)
        self.on("mkdir -p ~/.ssh; chmod 700 ~/.ssh; touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys")
        self.fp = self.on("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]

    def env(self):
        return f"ROS_DOMAIN_ID={self.domain} RMW_IMPLEMENTATION={self.rmw}"

    def ros(self, cmd, log="ros", extra=""):
        self.on(f"exec env {self.env()} {extra} bash -c '. /opt/ros/{self.distro}/setup.bash; . /ws/install/setup.bash; exec {cmd}' >/tmp/{log}.log 2>&1", detach=True)

    def isolate(self, peers="0.0.0.0/0"):
        """Client isolation: no UDP or ping to and from `peers`, SSH works.
        Outgoing packets are dropped at the interface, behind the copy that
        multicast delivers on the robot itself: its own nodes must keep
        finding each other, as they do behind a real access point."""
        for p in ("udp", "icmp"):
            self.on(f"iptables -A INPUT -p {p} -s {self.ip} -j ACCEPT; iptables -A INPUT -p {p} ! -i lo -s {peers} -j DROP", root=True)
        self.on("tc qdisc add dev eth0 clsact; for p in 17 1; do tc filter add dev eth0 egress protocol ip u32 match ip protocol $p 0xff "
                f"match ip dst {peers} action drop; done", root=True)

    def drop_ssh(self, ip=None):
        """End established SSH connections (of one client): the kernel resets
        them. Returns how many there were; none means nothing was tested."""
        q = "ss -tnH state established '( sport = :22 )'" + (f" dst {ip}" if ip else "")
        n = len(self.on(q, root=True).stdout.splitlines()); self.on(q.replace("ss -", "ss -K -", 1) + " >/dev/null", root=True); return n

    def slow(self, client, rate="5mbit"):
        """This much and no more to one client; the others are not limited."""
        self.on("tc qdisc del dev eth0 root 2>/dev/null; tc qdisc add dev eth0 root handle 1: htb default 1; tc class add dev eth0 parent 1: classid 1:1 htb rate 10gbit; "
                f"tc class add dev eth0 parent 1: classid 1:2 htb rate {rate}; tc filter add dev eth0 parent 1: protocol ip u32 match ip dst {client.ip} flowid 1:2", root=True)

    def play(self, args="", extra="", hd=0):
        """Replay; `args` as for the player. `hd`: also publish the recorded
        camera frames at that rate (Hz) as /camera/hd, a rate the recording
        does not have."""
        self.on("pkill -x player; sleep 0.3; true")
        self.ros(f"/ws/install/lib/llcamp/player /w/go2.clip {args} --ros-args -r __node:=go2_replay", "player", extra)
        self.hd = bool(hd)
        if hd:
            self.ros(f"/ws/install/lib/llcamp/player /w/go2.clip --only /camera/image_raw --rate /camera/image_raw={hd} --ros-args -r __node:=hd_replay -r /camera/image_raw:=/camera/hd", "hd", extra)
        for _ in range(100):
            time.sleep(0.2)
            if all(self.on(f"grep -c tx /tmp/{f}.log; true").stdout.strip() not in ("", "0") for f in ["player"] + ["hd"] * bool(hd)):
                return
        raise RuntimeError("the player does not run: " + self.on("tail -5 /tmp/player.log").stdout)

    def sent(self, a, b):
        """Messages due per topic between two times (interpolated): what the
        recorded rate asks for, whether or not the replay kept up."""
        def read(f):
            return [json.loads(l) for l in self.on(f"tail -400 /tmp/{f}.log").stdout.splitlines() if l.startswith('{"t"') and l.endswith("}}")]  # a program that dies leaves half a line
        out = self._sent(read("player"), a, b)
        if getattr(self, "hd", False):
            out["/camera/hd"] = self._sent(read("hd"), a, b)["/camera/image_raw"]
        return out

    @staticmethod
    def _sent(rows, a, b):
        def at(t, k):
            for x, y in zip(rows, rows[1:]):
                if x["t"] <= t <= y["t"]:
                    return x["due"][k] + (y["due"][k] - x["due"][k]) * (t - x["t"]) / (y["t"] - x["t"])
            return None
        return {k: (at(b, k), at(a, k)) for k in rows[-1]["due"]}


class Client(Machine):
    """One LabLink user. `kind`: humble, jazzy or lyrical (that ROS is
    installed), or none (no ROS at all)."""

    def __init__(self, net, i, kind, robots, bins, cpus=1.5, mem="900m", overlay=True, name=None, extra=()):
        self.i, self.kind, self.bins = i, kind, bins
        self.dir = RUN / f"c{i}"
        subprocess.run(["rm", "-rf", str(self.dir)])
        (self.dir / "run").mkdir(parents=True, mode=0o700); os.chmod(self.dir, 0o700)
        image = "lablink-ros-campaign:" + {"sim": "sim-humble"}.get(kind, kind)
        gid = os.stat("/var/run/docker.sock").st_gid
        super().__init__(net, name or f"c{i}-{kind}", f"{net.prefix}.{1 + i // 200}.{10 + i % 200}", image, cpus, mem,
                         ["-v", f"{bins}:/ll:ro", "-v", f"{HERE}/shim:/shim:ro", "-v", "/usr/bin/docker:/shim-real/docker:ro",
                          "-v", "/var/run/docker.sock:/var/run/docker.sock", "--group-add", str(gid), "-v", f"{self.dir}:{self.dir}",
                          "-v", f"{WORK}/ws-humble:{WORK}/ws-humble:ro", *(["-v", f"{WORK}/ws-sim:{WORK}/ws-sim:ro"] if (WORK / "ws-sim").is_dir() else []), "-v", f"{HERE}:/camp:ro", *extra])
        self.envs = [f"LABLINK_CONFIG={self.dir}/config.yaml", f"LABLINK_STATE_DIR={self.dir}/state", f"LABLINK_SOCKET={self.dir}/run/d.sock",
                     f"SHIM_SELF={self.name}", f"SHIM_SLICE={SLICE}"] + (["PATH=/shim:/usr/local/bin:/usr/bin:/bin"] if kind not in ("humble", "sim") else ["PATH=/usr/local/bin:/usr/bin:/bin"])
        # The robot's own messages: from the image, or built for the robot's distribution.
        self.overlay = (f"{WORK}/ws-humble/install/setup.bash" if kind != "humble" else "/ws/install/setup.bash") if overlay else None
        pub = self.on("mkdir -p ~/.ssh; chmod 700 ~/.ssh; ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519; cat ~/.ssh/id_ed25519.pub").stdout.strip()
        devs = ""
        for r in robots:
            with KEYS:
                r.on(f"echo {shlex.quote(pub)} >> ~/.ssh/authorized_keys")
            devs += f'      - {{name: {r.short}, usernames: [lab], expected_ips: ["{r.ip}"], host_key_fingerprints: ["{r.fp}"]}}\n'
        cfg = f"sites:\n  - id: lab\n    name: Lab\n    networks: [{{name: lan, cidr: {net.prefix}.0.0/22, active_scan: false}}]\n    devices:\n{devs}"
        (self.dir / "config.yaml").write_text(cfg); os.chmod(self.dir / "config.yaml", 0o600)
        self.daemon()

    def daemon(self):
        self.on(f"setsid /ll/lablinkd --no-mdns --no-color >{self.dir}/daemon.log 2>&1 </dev/null &", env=self.envs)

    def ready(self, robot, limit=90):
        t = time.time()
        while time.time() - t < limit:
            if self.ll("status", robot.short).returncode == 0:
                return round(time.time() - t, 1)
            time.sleep(0.5)
        return None

    def ll(self, *args, timeout=400):
        return self.on("/ll/lablink " + " ".join(shlex.quote(a) for a in args), check=False, timeout=timeout, env=self.envs)

    def ros(self, *args, timeout=400):
        t = time.time(); r = self.ll("ros", *args, "--json", timeout=timeout)
        try:
            v = json.loads(r.stdout)
        except ValueError:
            v = {}
        if "state" not in v and "connections" not in v and "fingerprint" not in v:  # it could not even try
            v = {"state": "error", "summary": (r.stdout[-600:] + r.stderr[-500:]).strip(), "environment": None, "causes": [], "attempts": [], "needs": []}
        v["_rc"], v["_s"] = r.returncode, round(time.time() - t, 2)
        return v

    def connect(self, robot, *args):
        o = ["--overlay", self.overlay] if self.overlay else []
        return self.ros("connect", robot.short, *o, *args)

    def consume(self, robot, topics, seconds, at=None, env=()):
        """Count for `seconds` from the time `at` (default: soon)."""
        at = at or time.time() + 6
        exe = str(Path(self.overlay).parent / "lib/llcamp/consumer")
        r = self.ll("ros", "exec", robot.short, "--", "env", *env, exe, f"{at:.3f}", str(seconds), *[f"{t}={TYPES[t]}" for t in topics], timeout=seconds + 120)
        for l in r.stdout.splitlines():
            if l.startswith('{"start"'):
                return json.loads(l)
        return {"error": (r.stdout[-300:] + r.stderr[-400:]).strip()}

    def close(self):
        # Isolated environments live in this client's namespaces.
        sh("bash", "-c", f"docker ps -q --filter label=llcamp.client={self.name} | xargs -r docker rm -f", check=False)
        super().close()


KEYS = threading.Lock()


def parallel(f, items, n=16):
    with cf.ThreadPoolExecutor(n) as ex:
        return list(ex.map(f, items))


def judge(robot, got, topics, rates={}):
    """Share of the messages due in the window that arrived, per topic. Over
    1: duplicates. `rates`: what the user limited, then that much is due. A client that started late has no result (None)."""
    if "error" in got:
        return {t: 0.0 for t in topics}
    if got["late"]:
        return {t: None for t in topics}
    for _ in range(20):  # until the replay's own count covers the window
        w = robot.sent(got["start"], got["end"])
        w = {t: w[t.removesuffix("/compressed")] for t in topics}
        if None not in [x for t in topics for x in w[t]]:
            break
        time.sleep(0.5)
    else:
        return {t: None for t in topics}
    # One message can be on its way at each end of the window.
    s = got["end"] - got["start"]
    return {t: round(got["topics"][t]["n"] / max(1.0, min(w[t][0] - w[t][1], rates.get(t, 1e9) * s) - 1), 4) for t in topics}


def environments():
    """Isolated environments that LabLink started for this run's clients."""
    r = sh("docker", "ps", "-a", "--filter", "label=llcamp.client", "--format", '{{.ID}} {{.Label "llcamp.client"}}').stdout
    return [l.split()[0] for l in r.splitlines() if l.split()[1].startswith(PRE + "-")]


def clean():
    """Remove what runs with this id left behind, and nothing else."""
    r = sh("docker", "ps", "-a", "--format", "{{.Names}}").stdout.split()
    old = environments() + [n for n in r if n.startswith(PRE + "-")]
    if old:
        sh("docker", "rm", "-f", *old, check=False)
    for n in sh("docker", "network", "ls", "--format", "{{.Name}}").stdout.split():
        if n == PRE or n.startswith(PRE + "-"):
            sh("docker", "network", "rm", n, check=False)
    subprocess.run(["rm", "-rf", str(RUN)])
