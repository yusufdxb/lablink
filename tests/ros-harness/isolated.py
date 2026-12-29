#!/usr/bin/env python3
"""ROS Connect with an isolated container environment, on this computer.

A robot container of a distribution this computer does not have, a private
lablinkd (own config, state and socket in a temporary directory; the
installed one is not touched), and LabLink's real image build. Checks that
the connection is verified through the container, that ros2 commands run in
it both ways, and that this computer's ROS installation and packages are
exactly as before. Simulation: the robot is a container.

  tests/ros-harness/isolated.py --bin target/debug [--robot jazzy]
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import CYC, Case, World, sh  # noqa: E402


def host_state():
    """Everything an isolated environment must leave alone."""
    h = hashlib.sha256()
    h.update(sh("dpkg-query", "-W", check=False).stdout.encode())
    for p in sorted(Path("/opt/ros").glob("*/*")):
        s = p.stat(); h.update(f"{p}{s.st_mtime_ns}{s.st_size}".encode())
    for f in (".bashrc", ".profile"):
        q = Path.home() / f
        h.update(q.read_bytes() if q.exists() else b"")
    return h.hexdigest()


class HostWorld(World):
    """The workstation is this computer; only the robot is a container."""

    def __init__(self, robot, bins, tmp):
        super().__init__("isolated", 250, robot=robot, bins=bins)
        self.tmp = Path(tmp)
        e = {k: v for k, v in os.environ.items() if not k.startswith(("ROS_", "RMW_", "CYCLONE", "LABLINK", "XDG_", "AMENT"))}
        self.env = dict(e, HOME=str(self.tmp), XDG_RUNTIME_DIR=str(self.tmp / "run"),
                        DOCKER_CONFIG=str(Path.home() / ".docker"))
        self.proc = None

    def __enter__(self):
        self.close()
        sh("docker", "network", "create", "--subnet", self.sub + ".0/24", self.net)
        sh("docker", "run", "-d", "--rm", "--init", "--name", self.rb, "--hostname", "robot", "--network", self.net,
           "--ip", f"{self.sub}.3", "-v", f"{Path(__file__).resolve().parent}:/h:ro",
           f"lablink-ros-harness:{self.robot_distro}", "sleep", "3600")
        self.on(self.rb, "ssh-keygen -A >/dev/null; /usr/sbin/sshd", root=True)
        for d in (".ssh", "run", ".config/lablink"):
            (self.tmp / d).mkdir(parents=True, mode=0o700)
        key = self.tmp / ".ssh/id_ed25519"
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        self.on(self.rb, f"echo '{key.with_suffix('.pub').read_text().strip()}' > ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys")
        fp = self.on(self.rb, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
        cfg = self.tmp / ".config/lablink/config.yaml"
        cfg.write_text(f"""sites:
  - id: lab
    name: Lab
    networks: [{{name: lan, cidr: {self.sub}.0/24, active_scan: false}}]
    devices:
      - {{name: robot, usernames: [lab], expected_ips: ["{self.sub}.3"], host_key_fingerprints: ["{fp}"], ssh: true}}
ssh:
  options: {{IdentityFile: "{key}"}}
"""); cfg.chmod(0o600)
        self.proc = subprocess.Popen([f"{self.bins}/lablinkd", "--no-mdns", "--no-color"], env=self.env,
                                     stdout=open(self.tmp / "daemon.log", "w"), stderr=subprocess.STDOUT)
        for _ in range(60):
            r = self.ll("status", "robot", "--json", check=False)
            if r.returncode == 0:
                return self
            time.sleep(0.5)
        raise RuntimeError(r.stdout[-900:] + r.stderr[-300:] + (self.tmp / "daemon.log").read_text()[-900:])

    def ll(self, *args, check=True, timeout=1500):
        r = subprocess.run([f"{self.bins}/lablink", *args], capture_output=True, text=True, env=self.env,
                           timeout=timeout, stdin=subprocess.DEVNULL)
        if check and r.returncode:
            raise RuntimeError(r.stdout[-500:] + r.stderr[-500:])
        return r

    def close(self):
        if self.proc:
            self.proc.terminate(); self.proc.wait(20)
        super().close()


def running(tmp):
    """Isolated environments of this test: they mount files from its home.
    Others on this computer may have their own."""
    ids = sh("docker", "ps", "-q", "--filter", "label=lablink.ros=1").stdout.split()
    at = [sh("docker", "inspect", i, "--format", "{{.Name}}{{range .Mounts}} {{.Source}}{{end}}", check=False).stdout.split() for i in ids]
    return [x[0] for x in at if any(m.startswith(str(tmp)) for m in x[1:])]


def main():
    a = argparse.ArgumentParser(); a.add_argument("--bin", required=True); a.add_argument("--robot", default="jazzy")
    a = a.parse_args(); c = Case(); before = host_state()
    if Path(f"/opt/ros/{a.robot}/setup.bash").exists():
        print(f"SKIP: this computer has ROS 2 {a.robot} itself"); return 0
    with tempfile.TemporaryDirectory(prefix="llros-") as t, HostWorld(a.robot, str(Path(a.bin).resolve()), t) as w:
        pid = w.node(f"ROS_DOMAIN_ID={w.domain} RMW_IMPLEMENTATION={CYC}")
        have = sh("docker", "image", "inspect", f"lablink-ros-env:{a.robot}", check=False).returncode == 0
        if not have:
            v = w.ros("connect", "robot"); c.state(v, "action-required")
            c.ok("asks before downloading", any(n["permission"] == "download" for n in v["needs"]), v["needs"])
            c.ok("nothing was built", sh("docker", "image", "inspect", f"lablink-ros-env:{a.robot}", check=False).returncode != 0)
        v = w.ros("connect", "robot", "--allow", "download", "--topic", "/chatter")
        c.state(v, "connected")
        env = v["environment"] or {}
        c.ok("isolated environment of the robot's distribution", env.get("runtime", {}).get("kind") == "container" and env.get("distro") == a.robot, env)
        c.works(w)
        r = w.ll("ros", "exec", "robot", "--", "bash", "-c", "echo $ROS_DISTRO; id -u; ros2 node list --no-daemon --spin-time 4", check=False)
        c.ok("runs as you, in that distribution, and sees the node", r.stdout.split()[:2] == [a.robot, str(os.getuid())] and "/robot_talker" in r.stdout, r.stdout + r.stderr)
        r = w.ll("ros", "exec", "robot", "--", "sh", "-c", "exit 7", check=False)
        c.ok("exit codes pass through", r.returncode == 7, r.returncode)
        w.on(w.rb, "pkill sshd", root=True, check=False)
        left = running(w.tmp)
        c.ok("no container left running", not left, left)
        c.ok("robot node not restarted", w.pid() == pid)
    c.ok("this computer's packages, ROS and shell files are unchanged", host_state() == before)
    bad = [r for r in c.rows if not r[1]]
    for n, ok, d in c.rows:
        print(f"{'ok  ' if ok else 'FAIL'}  {n}{': ' + d if d else ''}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
