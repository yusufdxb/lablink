#!/usr/bin/env python3
"""What user-mode emulation (qemu) can show about an ARM64 robot: the parts
of LabLink that run on the robot start and work with an aarch64 userland and
an aarch64 ROS 2 Humble. It cannot show:

- DDS between machines: qemu lacks IP_MULTICAST_IF, so no ROS node starts
  with multicast. LabLink must then say "failed", never "connected".
- Which nodes run: every program is called qemu in /proc.
- Speed. Kernel and network are this computer's.

  arm64.py BIN OUT.json     (needs lablink-ros-harness:humble-arm64:
  docker build --platform linux/arm64 --build-arg DISTRO=humble \\
      -t lablink-ros-harness:humble-arm64 tests/ros-harness)
"""
import json
import sys

from camp import *

IMAGE = "lablink-ros-harness:humble-arm64"
UNICAST = ('<CycloneDDS><Domain><General><Interfaces><NetworkInterface name="lo"/></Interfaces><AllowMulticast>false</AllowMulticast></General>'
           '<Discovery><ParticipantIndex>auto</ParticipantIndex><Peers><Peer address="127.0.0.1"/></Peers></Discovery></Domain></CycloneDDS>')


def main():
    out, rows = Path(sys.argv[2]), []

    def ok(what, cond, detail=""):
        rows.append(dict(check=what, ok=bool(cond), detail=str(detail)[:900])); print(f"{'ok  ' if cond else 'FAIL'} {what}{'' if cond else ': ' + str(detail)[:600]}", flush=True)
    clean(); budget(12, 12); net = Net()
    r = Robot(net, cpus=8, platform="linux/arm64", image=IMAGE)
    ok("the robot's userland is aarch64", r.on("uname -m").stdout.strip() == "aarch64")
    c = Client(net, 1, "humble", [r], sys.argv[1]); ok("SSH with a pinned key", c.ready(r) is not None)
    v = json.loads(c.ll("ros", "fingerprint", r.short, "--json").stdout)["fingerprint"]
    ok("fingerprint: architecture, system, ROS installation", v["host"]["arch"] == "aarch64" and v["distro"] == "humble" and v["host"]["python3"], (v["host"], v["distro"]))
    v = c.connect(r); ok("a robot whose DDS does not work is not called connected", v["_rc"] not in (0, 10), (v["state"], v["summary"]))
    c.ros("disconnect", r.short); time.sleep(3); ok("nothing left on the robot", "0" == r.on("pgrep -fc 'python3 -[c] .*(_lablink_relay_|lablink_probe)'; true").stdout.strip())
    c.close(); clean()
    p = sh("docker", "run", "--rm", "--init", "--platform", "linux/arm64", "--cgroup-parent", SLICE, "--network", "none", "--memory", "3g", "-e", "RMW_IMPLEMENTATION=" + CYC, "-e", "CYCLONEDDS_URI=" + UNICAST, "-e", "PEAK_MB=1200",  # natively about 250; emulated, more waits
          
           "-v", f"{HERE.parent.parent}/crates/lablink-ros/src/py:/src:ro", "-v", f"{HERE.parent}/ros-harness:/h:ro", IMAGE, "bash", "-c", ". /opt/ros/humble/setup.bash; exec python3 -B /h/relay_protocol.py --inside", check=False, timeout=600)
    got = [l for l in p.stdout.splitlines() if l.startswith(("ok ", "FAIL"))]
    for l in got:
        ok("relay program: " + l[5:].strip(), l.startswith("ok "), l)
    ok("relay program: the whole protocol test ran", len(got) >= 17 and p.returncode == 0, (len(got), p.returncode, p.stderr[-300:]))
    out.write_text(json.dumps(rows, indent=1)); sys.exit(any(not x["ok"] for x in rows))


main()
