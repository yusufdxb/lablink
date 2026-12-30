#!/usr/bin/env python3
"""F1, F2: a student's first connection, with the installed package and real
clicks: a fresh Ubuntu with ROS 2, a second computer with ROS nodes that they
have a login for. Measures from the first start of the app to the first live
message, typing included, and lists every step a person has to do.

Simulated: both computers are containers on one network, and a program clicks.
It moves on at once where a person reads: `--read S` waits S seconds before
every step, for a time closer to a person's.

  tests/ros-sources/newuser.py --deb FILE --out DIR [--read 3] [--relay]
"""
import argparse, json, os, shlex, subprocess, sys, time
from pathlib import Path

R = Path(__file__).resolve().parents[2]
a = argparse.ArgumentParser(); a.add_argument("--deb", required=True); a.add_argument("--out", type=Path, required=True)
a.add_argument("--read", type=float, default=0); a.add_argument("--relay", action="store_true", help="UDP between the two is blocked"); a.add_argument("--id", default="1"); a.add_argument("--programs", help="a directory whose programs replace the package's (development)")
a = a.parse_args(); a.out.mkdir(parents=True, exist_ok=True)
DESK, SRC, NET, SUB = f"llnew-{a.id}-desk", f"llnew-{a.id}-src", f"llnew-{a.id}", f"10.21{8 + int(a.id) % 2}.{int(a.id)}"
steps = []


def sh(*c, check=True, **k):
    r = subprocess.run(c, capture_output=True, text=True, **k)
    if check and r.returncode: raise RuntimeError(f"{c[:5]}: {r.stdout[-600:]}{r.stderr[-900:]}")
    return r.stdout + r.stderr


def on(cmd, check=True):
    return sh("docker", "exec", "-u", "tester", "-w", "/home/tester", "-e", "HOME=/home/tester", "-e", "USER=tester", "-e", "DISPLAY=:99", "-e", "XDG_RUNTIME_DIR=/run/user/1000",
              "-e", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", DESK, "bash", "-c", cmd, check=check)


def shot(n):
    on(f"xwd -root -silent > /var/tmp/{n}.xwd"); sh("docker", "cp", f"{DESK}:/var/tmp/{n}.xwd", str(a.out / f"{n}.xwd"))
    sh("ffmpeg", "-loglevel", "error", "-y", "-i", str(a.out / f"{n}.xwd"), str(a.out / f"{n}.png")); (a.out / f"{n}.xwd").unlink()


def gui(*what):
    return on("python3 /var/tmp/gui.py " + " ".join(shlex.quote(w) for w in what))


def do(text, *what):
    """One thing a person does."""
    time.sleep(a.read); t = time.time()
    try: gui(*what)
    except RuntimeError: shot("stuck"); raise
    steps.append(dict(step=text, seconds=round(time.time() - t, 1), at=round(time.time() - t0, 1))); print(f"{steps[-1]['at']:6.1f} s  {text}", flush=True)


def close():
    for c in (DESK, SRC): sh("docker", "rm", "-f", c, check=False)
    sh("docker", "network", "rm", NET, check=False)


close(); sh("docker", "network", "create", "--subnet", SUB + ".0/24", NET)
try:
    sh("docker", "run", "-d", "--name", DESK, "--hostname", "laptop", "--network", NET, "--ip", SUB + ".2", "--privileged", "--cgroupns=host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--tmpfs", "/run", "--tmpfs", "/run/lock", "lablink-newuser:humble")
    sh("docker", "run", "-d", "--init", "--name", SRC, "--hostname", "robot-pc", "--network", NET, "--ip", SUB + ".3", "--cap-add", "NET_ADMIN", "-v", f"{R}/tests/ros-harness:/h:ro", "lablink-ros-harness:humble", "sleep", "3600")
    sh("docker", "exec", SRC, "bash", "-c", "ssh-keygen -A >/dev/null; echo lab:student | chpasswd; /usr/sbin/sshd; iptables -A INPUT -p udp ! -i lo -j DROP" if a.relay else "ssh-keygen -A >/dev/null; echo lab:student | chpasswd; /usr/sbin/sshd")
    sh("docker", "exec", "-d", "-u", "lab", "-e", "HOME=/home/lab", SRC, "bash", "-c", ". /opt/ros/humble/setup.bash; ROS_DOMAIN_ID=7 exec python3 /h/node.py")
    end = time.time() + 60
    while time.time() < end and not any(w in on("systemctl --user is-system-running", check=False) for w in ("running", "degraded")): time.sleep(0.5)
    sh("docker", "cp", a.deb, f"{DESK}:/var/tmp/lablink.deb"); t = time.time(); sh("docker", "exec", DESK, "bash", "-c", "dpkg -i /var/tmp/lablink.deb || (apt-get update -qq; apt-get install -y -f -qq)"); install = time.time() - t
    if a.programs:
        for b in ("lablink", "lablinkd", "lablink-gui"): sh("docker", "cp", f"{a.programs}/bin/{b}", f"{DESK}:/usr/bin/{b}")
        sh("docker", "cp", f"{a.programs}/lib/lablink", f"{DESK}:/usr/lib/")
    for f in ("scripts/gui-tour.py", "tests/cleanroom/gui.py"): sh("docker", "cp", str(R / f), f"{DESK}:/var/tmp/")
    sh("docker", "cp", str(R / "Cargo.toml"), f"{DESK}:/var/Cargo.toml")
    on("Xvfb :99 -noreset -screen 0 1160x820x24 >/tmp/x.log 2>&1 & sleep 1.5"); print(on("lablink --version").strip(), f"installed in {install:.1f} s")
    exec((Path(__file__).with_name("newuser_steps.py")).read_text())
finally:
    if not os.environ.get("KEEP"): close()
