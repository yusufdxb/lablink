#!/usr/bin/env python3
"""Hours of ordinary use with trouble in between, on simulated machines.

  endurance.py BIN OUTDIR --hours 9 [--clip CLIP]

Two robots: a TurtleBot3 in Gazebo with Nav2 (sim.py), and one that replays
recorded GO2 sensor data unchanged (recorded.py). Four operators stay for the
whole time, by direct DDS and by relay, with ROS and without. In every round
each of them meets one event (the path is cut, weak or late, LabLink or its
relay is killed, SSH sessions are dropped, it disconnects and connects
again), then has to get back by itself or with one `connect`, and is measured:
is the data complete and unchanged, do numbered commands arrive once and not
late, does the robot reach the goal it was sent to by the physics engine's
own account. One line of JSON per result in OUTDIR/rounds.jsonl; memory,
threads, files and processes every minute in OUTDIR/usage.jsonl.
"""
import argparse
import math
import random
import sys
import threading
import traceback

import account
import recorded
import sim
from camp import *

L = threading.Lock()


def put(name, **v):
    with L, open(A.out / name, "a") as f:
        f.write(json.dumps(dict(t=round(time.time(), 1), **v)) + "\n")


class Op(sim.Operator):
    def __init__(self, net, i, kind, robots, way):
        super().__init__(net, i, "sim" if kind == "humble" else kind, robots, A.bin); self.way, self.robots = way, robots
        self.args = {r.short: (["--allow", "relay", "--for", "24h", "--via", "relay"] + (["--send", "/cmd_vel", "--send", "/goal_pose"] if r.short == "tb3" else []) if way == "relay" else []) for r in robots}

    def join(self, r):
        return self.connect(r, *self.args[r.short])

    def works(self, r):
        s = self.ros("status", r.short); c = (s.get("connections") or [{}])[0]
        return s["_rc"] in (0, 10) and (self.way != "relay" or bool((c.get("relay") or {}).get("up"))), c


def cut(c, sec, spec="loss 100%"):
    c.link(spec); c.on("tc qdisc add dev eth0 clsact 2>/dev/null; tc filter add dev eth0 ingress protocol ip matchall action drop" if spec == "loss 100%" else "true", root=True, check=False)
    time.sleep(sec); c.link(None); c.on("tc qdisc del dev eth0 clsact 2>/dev/null; true", root=True)


def again(c):
    for r in c.robots:
        c.ros("disconnect", r.short)
    for r in c.robots:
        v = c.join(r)
        if v["_rc"] not in (0, 10):
            put("rounds.jsonl", kind="connect-failed", client=c.name, robot=r.short, state=v["state"], summary=v["summary"][:600])


def drop(c):
    n = sum(r.drop_ssh(c.ip) for r in c.robots)
    if c.way == "relay" and n < len(c.robots):
        raise RuntimeError(f"only {n} SSH sessions to drop")


EVENTS = {
    "nothing": lambda c: time.sleep(5), "cut 2 s": lambda c: cut(c, 2), "cut 15 s": lambda c: cut(c, 15), "cut 60 s": lambda c: cut(c, 60),
    "weak link 30 s (3 % loss, 40 ms)": lambda c: cut(c, 30, "delay 40ms 15ms loss 3%"), "disconnect and connect": again,
    "daemon killed": lambda c: (c.on("pkill -9 lablinkd; true"), time.sleep(3), c.daemon()), "SSH sessions dropped": drop,
    "flapping, 6 times 1 s": lambda c: [(cut(c, 1), time.sleep(2)) for _ in range(6)],
}


def measure(c, go2, n, event):
    """Recorded data, unchanged? For 20 s."""
    at = time.time() + 7; exe = str(Path(c.overlay).parent / "lib/llcamp/consumer"); spec = [f"{t}={x['type']}{'' if x['reliable'] else ':be'}" for t, x in CLIP.items()]
    relay = c.way == "relay"
    if relay:  # an interruption before this must not excuse anything in it
        if not account.settled(c, go2):
            return dict(ok=False, error="the relay did not come back")
    at = time.time() + 7; before = account.status(c, go2); wire = f"/tmp/wire-{n}"
    run = (f"export CYCLONEDDS_URI=\"${{CYCLONEDDS_URI:+$CYCLONEDDS_URI,}}<Tracing><Category>trace</Category><OutputFile>{wire}</OutputFile></Tracing>\"; " if relay else "") + f"env LLCAMP_TRACE=1 LLCAMP_DEPTH=5000 {exe} {at:.3f} 20 {' '.join(spec)}" + (f"; grep -aE ': (DATA|SEDP ST0|INFOTS|HDR)' {wire} | grep -av ': data('; rm -f {wire}" if relay else "")  # the environment and its files end with the command
    o = c.ll("ros", "exec", go2.short, "--", "bash", "-c", run, timeout=150).stdout.splitlines(); end = [json.loads(l) for l in o if l.startswith('{"start"')]
    if not end:
        return dict(ok=False, error=o[-3:])
    end = end[0]; got, pub, stamps = {t: [] for t in CLIP}, {t: [] for t in CLIP}, {t: [] for t in CLIP}; time.sleep(1.5)
    for l in o:
        if l.startswith("M "):
            _, t, k, h, ns = l.split()[:5]; got[t].append((int(k), h, int(ns))); stamps[t].append(int(l.split()[5]))
    for l in go2.on("tail -n 70000 /tmp/pub.log").stdout.splitlines()[1:]:
        f = l.split()
        if len(f) == 5 and f[0] in pub:
            pub[f[0]].append((int(f[3]), int(f[1]), int(f[4])))
    r = {t: recorded.compare([b for _, b in x["rows"]], got[t], pub[t], end["start"], end["end"]) for t, x in CLIP.items()}; low = {t: x["share"] for t, x in r.items() if x["share"] < 0.95}
    wrong = {t: [x["not_recorded"], x["twice"], x["out_of_order"]] for t, x in r.items() if x["not_recorded"] or x["twice"] or x["out_of_order"]}
    # By relay each missing message must be in one of LabLink's counts, or be
    # one that this consumer itself did not take in time.
    missing = {t: x["missing"] for t, x in r.items() if x["missing"]}; said = {}
    if relay:
        time.sleep(5); after = account.status(c, go2); said = {k: after.get(k, 0) - before.get(k, 0) for k in ("dropped", "commands_lost", "unknown", "interruptions")}; hop = 0
        if missing:
            hop = sum(account.last_hop((l for l in o if l[:1].isdigit()), stamps)[0].values())
        said.update(last_hop=hop, uncounted=after.get("uncounted"))
    silent = relay and sum(missing.values()) > said["last_hop"] + said["dropped"] - said["commands_lost"] + said["unknown"] and not said["interruptions"] or bool(said.get("uncounted"))
    # Not proven either way: the connection broke meanwhile. Look again.
    torn = relay and bool(said["interruptions"]) and sum(missing.values()) > said["last_hop"] + said["dropped"] - said["commands_lost"] + said["unknown"]
    if missing:
        import gzip
        with gzip.open(A.out / f"raw-{c.name}-{n}-{int(at)}.json.gz", "wt", compresslevel=3) as f:
            json.dump(dict(event=event, got=got, pub=pub, end=end, said=said), f)
    return dict(missing=missing, said=said, silent=silent, torn=torn, ok=not silent and not torn and not low and not wrong and not end["late"], late=end["late"], arrived=sum(x["arrived"] for x in r.values()), published=sum(x["published"] for x in r.values()), low=low, wrong=wrong, lidar_ms=[r["/utlidar/cloud"][k] for k in ("ms_p50", "ms_p95", "ms_max")], state_ms=[r["/lowstate"][k] for k in ("ms_p50", "ms_p95", "ms_max")])


SEQ = [1000]


def drive(c, tb):
    """One operator steers at a time."""
    with STEER:
        tb.stop(); SEQ[0] += 1000; t = time.time(); v = c.do(tb, "vel", 0.0, 0.4, 4, 20, SEQ[0]); time.sleep(1); m = sim.commands(tb, v.get("sent", []), t); lost = [i for i in m["missing"] if c.way == "relay" or i != SEQ[0]]  # DDS may lose the first one, sent while the two ends still find each other
        good = m["sent"] > 60 and not lost and m["sent"] - m["arrived"] == len(m["missing"]) and not (m["twice"] or m["out_of_order"] or m["unknown"] or m["late_1s"])
        x, y = max(GOALS, key=lambda g: sim.near(tb, *g)); t = time.time(); g = c.do(tb, "goalpose", x, y) if c.way == "relay" else c.do(tb, "nav", x, y, 0, 100)
        there = wait(lambda: sim.near(tb, x, y) < 0.35, 100); tb.still(); d = sim.near(tb, x, y); once = len(tb.truth("g", t)) == 1 if c.way == "relay" else g.get("status") == 4
        return dict(ok=good and there is not None and d < 0.45 and once, commands=m, goal=[x, y], distance_m=d, seconds=there, goal_once=once, error=v.get("error") or g.get("error"))


def wait(f, limit, every=0.5):
    t = time.time()
    while time.time() - t < limit:
        if f():
            return round(time.time() - t, 1)
        time.sleep(every)
    return None


def usage(cs, rs):
    ps = "ps -eo rss=,nlwp=,args= | awk '/^ *[0-9]+ +[0-9]+ .*(lablinkd|_lablink_relay_)/ && !/awk|bash -c/ {print $1, $2, ($3 ~ /lablinkd/ ? \"daemon\" : \"relay\")}'"
    while not STOP.is_set():
        for m in cs + rs:
            try:
                p = [l.split() for l in m.on(ps, check=False, timeout=30).stdout.splitlines()]; row = dict(machine=m.name, mb=m.mem() >> 20, cpu_s=round(m.cpu() / 1e6, 1), bytes=m.bytes())
                row["daemon_kb"] = max((int(x[0]) for x in p if x[2] == "daemon"), default=None); row["daemon_threads"] = max((int(x[1]) for x in p if x[2] == "daemon"), default=None); row["relays"] = sum(x[2] == "relay" for x in p); row["relay_kb"] = max((int(x[0]) for x in p if x[2] == "relay"), default=None)
                row["all_processes"] = int(m.on("ls -d /proc/[0-9]* | wc -l", check=False).stdout or 0)
                if m in cs:
                    row["daemon_files"] = int(m.on("ls /proc/$(pgrep -x lablinkd | head -1)/fd 2>/dev/null | wc -l", check=False).stdout or 0); row["state_kb"] = int(sh("du", "-sk", str(m.dir / "state"), check=False).stdout.split()[0])
                else:
                    row["zombies"] = int(m.on("ps -eo stat= | grep -c ^Z; true").stdout or 0)
                put("usage.jsonl", **row)
            except Exception as e:
                put("usage.jsonl", machine=m.name, error=repr(e)[:200])
        put("usage.jsonl", machine="computer", others_cores=round(others_cores(), 1), environments=len(environments()), throttled_s=round(stat_us(cg(SLICE)).get("throttled_usec", 0) / 1e6, 1))
        STOP.wait(60)


def operator(c, tb, go2, end, rng):
    n = 0
    while time.time() < end:
        n += 1; ev = rng.choice(list(EVENTS)); t = time.time(); row = dict(kind="round", n=n, client=c.name, way=c.way, event=ev, others_cores=round(others_cores(0.5), 1))
        try:
            EVENTS[ev](c); t1 = time.time(); back = {}
            for r in c.robots:
                s = wait(lambda: c.works(r)[0], 150); back[r.short] = s; row.setdefault("relay_restarts", {})[r.short] = (c.works(r)[1].get("relay") or {}).get("restarts")
                if s is None:  # what a person would do next
                    v = c.join(r); row.setdefault("needed_connect", []).append([r.short, v["state"], v["summary"][:300]])
            row["back_s"] = back; row["data"] = measure(c, go2, n, ev)
            if row["data"].get("silent"):
                raise RuntimeError("a silent loss: " + json.dumps({k: row["data"].get(k) for k in ("missing", "said")}))
            if not row["data"]["ok"]:  # still on its way back? Say so, and look once more
                row["data_first"], row["data"] = row["data"], (time.sleep(45), measure(c, go2, n, ev))[1]
            row["steering"] = drive(c, tb); row["ok"] = row["data"]["ok"] and row["steering"]["ok"] and "needed_connect" not in row and None not in back.values()
        except Exception as e:
            row.update(ok=False, exception=repr(e)[:600], where=traceback.format_exc()[-600:])
        row["seconds"] = round(time.time() - t, 1); put("rounds.jsonl", **row); print(f"{time.strftime('%H:%M:%S')} {'ok  ' if row['ok'] else 'FAIL'} {c.name} {n} {ev} {row.get('back_s')} {'' if row['ok'] else json.dumps({k: row.get(k) for k in ('data', 'steering', 'needed_connect', 'exception')})[:700]}", flush=True)
        time.sleep(rng.uniform(5, 25))


def main():
    global CLIP, STEER, STOP, GOALS
    GOALS = [(0.55, -0.55), (-1.8, -0.5), (0.55, 0.6)]; STEER, STOP = threading.Lock(), threading.Event(); length, CLIP = recorded.load(A.clip); account.CLIP = CLIP; clean(); budget(12, 14); net = Net(); cs = []
    try:
        tb = sim.Sim(net); go2 = Robot(net, "go2", 11, domain=41, cpus=3, mem="2500m"); go2.ros(f"/ws/install/lib/llcamp/player /w/{Path(A.clip).name} --split /tf --keep >(exec cat >>/tmp/pub.log) --ros-args -r __node:=go2_replay", "player"); time.sleep(3)
        cs = [Op(net, 1, "humble", [tb, go2], "direct"), Op(net, 2, "none", [tb, go2], "direct"), Op(net, 3, "humble", [tb, go2], "relay"), Op(net, 4, "none", [tb, go2], "relay")]
        for c in cs:
            for r in c.robots:
                c.ready(r); v = c.join(r); print(c.name, r.short, v["state"], v["summary"][:160], flush=True); c.ll("ros", "policy", r.short, "--interval", "60")
                assert v["_rc"] in (0, 10), v["summary"]
        pids = [tb.on("pgrep -f [c]omponent_container_isolated | head -1").stdout.strip(), go2.on("pgrep -x player").stdout.strip()]; u = threading.Thread(target=usage, args=(cs, [tb, go2])); u.start(); end = time.time() + A.hours * 3600

        def trim():  # the test's own logs must not grow without end
            while not STOP.wait(600):
                go2.on("n=$(($(stat -c %s /tmp/pub.log) - 20000000)); [ $n -gt 4096 ] && fallocate --punch-hole --offset 0 --length $((n / 4096 * 4096)) /tmp/pub.log; true", check=False)  # frees old space, never touches what is being appended (a rewrite lost 96 lines each time); tb.on("tail -n 40000 /tmp/truth.jsonl > /tmp/t2 && cat /tmp/t2 > /tmp/truth.jsonl; true", check=False)
        threading.Thread(target=trim, daemon=True).start()
        with cf.ThreadPoolExecutor(4) as ex:
            list(ex.map(lambda c: operator(c, tb, go2, end, random.Random(c.i)), cs))
        STOP.set(); u.join(); same = [tb.on("pgrep -f [c]omponent_container_isolated | head -1").stdout.strip(), go2.on("pgrep -x player").stdout.strip()] == pids
        for c in cs:
            [c.ros("disconnect", r.short) for r in c.robots]
        time.sleep(15); left = {r.short: r.on("pgrep -fc '^python3 -c .*_lablink_'; true").stdout.strip() for r in (tb, go2)}
        put("rounds.jsonl", kind="end", robots_programs_never_restarted=same, lablink_left_on_robots=left, environments_left=len(environments()), history={c.name: c.ll("ros", "history", "go2").stdout[-1500:] for c in cs}); print("end", same, left, len(environments()), flush=True)
    finally:
        STOP.set(); [c.close() for c in cs]; clean()


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out", type=Path); p.add_argument("--hours", type=float, default=9); p.add_argument("--clip", default=str(WORK / "data.clip")); A = p.parse_args(); A.out.mkdir(parents=True, exist_ok=True); sim.A = argparse.Namespace(bin=A.bin, out=str(A.out / "sim.json"), clients="")
    main()
