#!/usr/bin/env python3
"""How many clients one source serves: robot.py (state topics, LiDAR scan, 130 kB
cloud, JPEG camera: about 20 Mbit/s for each client) and N clients, each a whole LabLink
of its own. Served: every topic at 95 % of its rate or more. One computer plays
all of them, so a limit found is a lower bound.
  clients.py --bin DIR --out FILE [--ways relay,dds] [--n 1,4,8,16] [--rmw fast|cyclone]"""
import argparse, json, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sources as S  # noqa: E402

p = argparse.ArgumentParser(); p.add_argument("--bin", required=True); p.add_argument("--out", type=Path, required=True); p.add_argument("--ways", default="relay,dds"); p.add_argument("--n", default="1,4,8,16"); p.add_argument("--rmw", default="fast"); p.add_argument("--seconds", type=int, default=12)
a = p.parse_args(); rmw = S.FAST if a.rmw == "fast" else S.CYC; rows = []
TOPICS = "/scan /odom /tf /imu /joint_states /battery_state /pointcloud /camera/camera_info /camera/image_raw/compressed"


def cpu(c):
    i = S.sh("docker", "inspect", "-f", "{{.Id}}", c).stdout.strip(); f = next(Path("/sys/fs/cgroup").glob(f"**/docker-{i}.scope")) / "cpu.stat"
    return int(f.read_text().split()[1]) / 1e6


class More(S.Source):
    """Another client of the first one's source."""

    def __enter__(self): return self


with S.Source("cap", 60, bins=a.bin) as w:
    w.on(w.rb, f"exec env {S.D(w, rmw)} bash -c '. /opt/ros/humble/setup.bash; exec python3 /t/robot.py /tmp/robot.log >/tmp/robot.out 2>&1'", detach=True); time.sleep(4)
    key = w.on(w.ws, "cat ~/.ssh/id_ed25519").stdout; cs = [w.ws]
    try:
        for n in sorted(int(x) for x in a.n.split(",")):
            for k in range(len(cs), n):
                c = f"llsrc-cap-c{k}"; S.sh("docker", "rm", "-f", c, check=False)
                S.sh("docker", "run", "-d", "--rm", "--init", "--name", c, "--network", w.net, "--ip", f"{w.sub}.{10 + k}", "-v", f"{a.bin}:/ll:ro", "-v", f"{HERE}:/t:ro", "lablink-ros-harness:humble", "sleep", "3600"); cs.append(c)
                x = More("cap", 60, bins=a.bin); x.ws = c
                S.sh("docker", "exec", "-i", "-u", "lab", c, "bash", "-c", "mkdir -p -m 700 ~/.ssh; cat > ~/.ssh/id_ed25519; chmod 600 ~/.ssh/id_ed25519", stdin=key); x.config(f"{w.sub}.3", w.fp); x.daemon()
            for way in a.ways.split(","):
                def ready(c):
                    x = More("cap", 60, bins=a.bin); x.ws = c; v = x.ros("connect", "robot", "--mode", way, "--allow", "relay"); return v["state"]
                with ThreadPoolExecutor(4) as ex: st = list(ex.map(ready, cs))
                time.sleep(2); t0, c0 = time.time(), cpu(w.rb)

                def use(c):
                    x = More("cap", 60, bins=a.bin); x.ws = c
                    r = x.ll("ros", "exec", "robot", "--", "timeout", "90", "python3", "/t/client.py", str(a.seconds), *TOPICS.split(), check=False)
                    l = [q for q in r.stdout.splitlines() if q.startswith("@@client ")]; return json.loads(l[0][9:]) if l else {}
                with ThreadPoolExecutor(n) as ex: got = list(ex.map(use, cs))
                used = (cpu(w.rb) - c0) / (time.time() - t0)
                worst = min((min((v.get("hz", 0) / v["want"] if v.get("n") else 0) for v in g.values()) if g else 0) for g in got)
                r = dict(way=way, n=n, rmw=a.rmw, connected=sum(s in S.WORKS for s in st), worst_share=round(worst, 3), served=worst >= .95, missed=sum(v.get("missed", 0) for g in got for v in g.values()), doubled=sum(v.get("doubled", 0) for g in got for v in g.values()),
                         arrived=sum(v["n"] for g in got for v in g.values()), source_cores=round(used, 2)); rows.append(r); print(r, flush=True); a.out.write_text(json.dumps(rows, indent=1))
    finally:
        for c in cs[1:]: S.sh("docker", "rm", "-f", c, check=False)
