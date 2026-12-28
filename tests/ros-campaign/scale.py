#!/usr/bin/env python3
"""How many clients one robot can serve. Clients are added until 64 (or
until the budget or the robot gives out); at every population each workload
runs on all of them at once.

  scale.py BIN OUT.json --transport native|relay [--no-multicast] [--link SPEC] [--max 64]
           [--workloads state,lidar,camera,full]

A population is sustained when every client, all in the same window, receives
at least 95 % of what the recording's rate asks for on every topic, and the 95th percentile from the robot's stamp to the client is under
100 ms for the LiDAR. What limits is read from the kernel: the robot's CPU,
its busiest process, the shaped link, and the campaign's own CPU budget (then
the number is a lower bound, not the robot's limit).
"""
import argparse
import json
import statistics

from camp import *

LOADS = {"state": STATE, "lidar": STATE + ["/utlidar/cloud", "/scan"], "camera": ["/utlidar/cloud", "/camera/hd"],
         "full": STATE + ["/utlidar/cloud", "/scan", "/camera/hd"], "tuned": STATE + ["/utlidar/cloud", "/scan", "/camera/hd/compressed"]}
KINDS = ["humble", "jazzy", "lyrical", "none"]


def busiest(m, sec):
    """CPU share of the busiest processes on a machine, by /proc."""
    r = m.on(f"top -b -d {sec} -n 2 -w 200 | awk '/^top/{{n++}} n==2 && $1 ~ /^[0-9]+$/ && $9+0>1' | sort -k9 -rn | head -5 | awk '{{print $9,$12,$13,$14}}'", root=True, check=False).stdout
    return [l.strip()[:60] for l in r.splitlines()]


def busy_cores():
    """CPU seconds used on this computer since it started."""
    t = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
    return (sum(t) - t[3] - t[4]) / os.sysconf("SC_CLK_TCK")


def main():
    p = argparse.ArgumentParser(); p.add_argument("bins"); p.add_argument("out"); p.add_argument("--transport", default="native")
    p.add_argument("--link"); p.add_argument("--rate", action="append", default=[]); p.add_argument("--jpeg", action="append", default=[]); p.add_argument("--no-multicast", action="store_true"); p.add_argument("--max", type=int, default=64); p.add_argument("--workloads", default="state,lidar,camera,full")
    p.add_argument("--cpus", type=int, default=16); p.add_argument("--mem", type=int, default=13); p.add_argument("--robot-cpus", type=float, default=8)
    p.add_argument("--window", type=int, default=12); p.add_argument("--hd", type=float, default=15); p.add_argument("--steps", default="1,2,4,8,16,32,64")
    a = p.parse_args(); clean(); budget(a.cpus, a.mem); net = Net()
    r = Robot(net, cpus=a.robot_cpus); r.play(hd=a.hd)
    if a.transport == "relay":
        # Client isolation: only TCP (SSH) passes.
        r.isolate()
    if a.no_multicast:  # as an access point that does not pass it on
        r.on("tc qdisc add dev eth0 clsact; tc filter add dev eth0 egress protocol ip u32 match ip dst 224.0.0.0/4 action drop; iptables -A INPUT -i eth0 -d 224.0.0.0/4 ! -s " + r.ip + " -j DROP", root=True)
    r.link(a.link); cs, rows, dead = [], [], set(); sl = cg(SLICE)
    try:
        for n in [int(x) for x in a.steps.split(",") if int(x) <= a.max]:
            free = int([l for l in open("/proc/meminfo") if "MemAvailable" in l][0].split()[1]) / 1e6
            if free < 4 or int((sl / "memory.current").read_text()) > a.mem * 0.88e9:
                rows.append(dict(n=n, stopped=f"memory budget ({free:.1f} GB free on the computer, {int((sl / 'memory.current').read_text()) / 1e9:.1f} GB used by the campaign)")); break
            busy = quiet()
            t = time.time()
            new = parallel(lambda i: Client(net, i, KINDS[(i - 1) % 4], [r], a.bins), range(len(cs) + 1, n + 1), 16)
            ready = parallel(lambda c: c.ready(r, 120), new, 64); started = time.time() - t
            t = time.time(); args = ["--allow", "relay", "--for", "6h"] if a.transport == "relay" else []
            args = args + [x for r_ in a.rate for x in ("--rate", r_)] + [x for j in a.jpeg for x in ("--jpeg", j)]
            con = parallel(lambda c: c.connect(r, *args), new, 64); together = time.time() - t
            cs += new; good = [v["_rc"] in (0, 10) for v in con]
            row = dict(n=n, others_cores=busy, new=len(new), ready=sum(x is not None for x in ready), connected=sum(good), start_s=round(started, 1), connect_wall_s=round(together, 1),
                       connect_s=sorted(v["_s"] for v in con), modes=sorted({(v["environment"] or {}).get("runtime", {}).get("kind", "-") + "/" + v["state"] for v in con}),
                       failures=[(c.name, v["state"], v["summary"][:300]) for c, v, g in zip(new, con, good) if not g][:6], loads={})
            print(f"n={n}: started {started:.0f}s, connected {sum(good)}/{len(new)} in {together:.0f}s", row["failures"][:2], flush=True)
            # A client whose first try failed tries once more, alone in time.
            for c, g in zip(new, good):
                if not g and c.connect(r, *args)["_rc"] not in (0, 10):
                    dead.add(c.name)
            row["connected_after_retry"] = len(new) - len([c for c in new if c.name in dead])
            time.sleep(3)
            for w in a.workloads.split(","):
              for attempt in range(6):  # until other work leaves a whole window alone
                quiet(); topics = LOADS[w]; live = [c for c in cs if c.name not in dead]
                at = time.time() + 8 + 0.4 * len(live)

                def load():
                    now = lambda: (stat_us(sl), r.cpu(), r.bytes(), time.time(), busy_cores())
                    time.sleep(max(0, at - time.time())); x = now(); top = busiest(r, 4)
                    time.sleep(max(0, at + a.window - time.time())); return x, now(), top
                with cf.ThreadPoolExecutor(1) as ex:
                    f = ex.submit(load); got = parallel(lambda c: c.consume(r, topics, a.window, at), live, 64)
                    (s0, r0, b0, t0, o0), (s1, r1, b1, t1, o1), procs = f.result(); dt = t1 - t0
                outside = round((o1 - o0 - (s1["usage_usec"] - s0["usage_usec"]) / 1e6) / dt, 1)
                if outside <= 8:
                    break
                print(f"   {w}: other work used {outside} cores, again", flush=True)
              shares = parallel(lambda g: judge(r, g, topics, {k: float(v) for k, v in (x.split("=") for x in a.rate)}), got, 8)
              mins = [min((x or 0) for x in s.values()) for s in shares]
              lat = [g["topics"]["/utlidar/cloud"]["p95"] for g in got if "topics" in g and "/utlidar/cloud" in topics]
              cam = next((t for t in topics if t.startswith("/camera")), None)
              hd = [g["topics"][cam]["p95"] for g in got if "topics" in g and cam]
              imu = [g["topics"]["/utlidar/imu"]["p95"] for g in got if "topics" in g and "/utlidar/imu" in topics]
              mbit = [sum(t["bytes"] for t in g["topics"].values()) * 8 / a.window / 1e6 for g in got if "topics" in g]
              per = {t: round(statistics.mean((s[t] or 0) for s in shares), 3) for t in topics}
              ok = len(live) == n and min(mins) >= 0.95 and max(max((x or 0) for x in s.values()) for s in shares) < 1.5 and (not lat or max(lat) < 100)
              q = dict(others_cores=outside, disturbed=outside > 8, sustained=ok, clients=len(live), worst_share=min(mins), late=sum(bool(g.get("late")) for g in got), served=sum(m >= 0.95 for m in mins), mean_share=per, lidar_p95_ms=max(lat) if lat else None, imu_p95_ms=max(imu) if imu else None, client_mbit=[round(min(mbit), 2), round(max(mbit), 2)] if mbit else None, camera_p95_ms=max(hd) if hd else None,
                       errors=[g["error"][-200:] for g in got if "error" in g][:3],
                       robot_cores=round((r1 - r0) / dt / 1e6, 2), all_cores=round((s1["usage_usec"] - s0["usage_usec"]) / dt / 1e6, 2), throttled_pct=round((s1["throttled_usec"] - s0["throttled_usec"]) / dt / 1e4, 1),
                       robot_tx_mbit=round((b1[1] - b0[1]) * 8 / dt / 1e6, 1), robot_top=procs, mem_gb=round(int((sl / "memory.current").read_text()) / 1e9, 2), robot_mem_gb=round(r.mem() / 1e9, 2))
              row["loads"][w] = q
              print(f"   {w:7} {'OK  ' if ok else 'FAIL'} served {q['served']}/{n} worst {q['worst_share']:.2f} lidar p95 {q['lidar_p95_ms']} cam p95 {q['camera_p95_ms']} robot {q['robot_cores']} cores tx {q['robot_tx_mbit']} Mb/s all {q['all_cores']} cores throttled {q['throttled_pct']}% mem {q['mem_gb']} top {procs[:2]} {q['errors'][:1]}", flush=True)
            rows.append(row); Path(a.out).write_text(json.dumps(dict(args=vars(a), rows=rows), indent=1))
            # More clients cannot do better: two populations in a row that no
            # workload is sustained at end the run.
            if len(rows) > 1 and not any(q["sustained"] for x in rows[-2:] for q in x["loads"].values()):
                print("   nothing is sustained any more", flush=True); break
    finally:
        parallel(lambda c: c.close(), cs, 16); clean()


main()
