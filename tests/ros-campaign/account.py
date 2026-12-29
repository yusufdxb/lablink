#!/usr/bin/env python3
"""Is every message accounted for? Recorded GO2 data comes from the robot
through the relay, numbered commands go to it, and each single message is
followed: published, read by the consumer, or in one of LabLink's counts.

  account.py BIN OUTDIR CLIP [--rounds N | --hours H] [--only WORD]

One round is 40 s with one event in the middle. "Lost" is judged by order
alone (recorded.align), each publisher for itself. What disappears between
LabLink's end here and the consumer (its own receive buffer, as with any ROS
program) is told apart by the consumer's own DDS trace, which has the
sequence numbers. All raw data of a round that is not exact is kept.

A round fails when a message is missing that LabLink neither counts as lost,
nor reports as of unknown fate, nor as published while the connection was
interrupted; when LabLink reports more than is missing; or when a command
arrives twice, late or unannounced.
"""
import argparse
import collections
import gzip
import random
import re
import sys

import recorded
from camp import *

SINK = """import rclpy,time
from std_msgs.msg import String
rclpy.init(); n=rclpy.create_node("sink"); f=open("/tmp/sink.log","a",buffering=1)
n.create_subscription(String,"/sim_cmd",lambda m: f.write("%s %.4f\\n"%(m.data,time.time())),200); rclpy.spin(n)"""
# After each command: was anybody listening when it was sent?
SEND = """import rclpy,time,sys
from std_msgs.msg import String
tag,at,sec=sys.argv[1],float(sys.argv[2]),float(sys.argv[3]); rclpy.init(); n=rclpy.create_node("operator"); p=n.create_publisher(String,"/sim_cmd",10)
while p.get_subscription_count()<1 and time.time()<at+5: rclpy.spin_once(n,timeout_sec=.1)
time.sleep(max(0,at-time.time())); i=0
while time.time()<at+sec:
    t=time.time(); k=p.get_subscription_count(); p.publish(String(data="%s %d %.4f"%(tag,i,t))); print("C",i,"%.4f"%t,k); i+=1; time.sleep(max(0,at+i/20-time.time()))
time.sleep(1); print("end",flush=True)"""
WIRE = re.compile(r"\] +([\w.]+): (?:HDR\(|INFOTS\((?:(\d+)\.(\d{9})|)|DATA(?:FRAG)?\(([0-9a-f:]+) -> \S+ #(\d+)|SEDP ST0 ([0-9a-f:]+) \S+ \S+ writer [^(\n]*\([^)\n]*\)\.rt(/\S+)/[^/\s]+ )")


def status(c, r):
    s = (c.ros("status", r.short).get("connections") or [{}])[0]; return s.get("relay") or {}


def settled(c, r, limit=90):
    """Wait until the relay is up and has counted its last interruption."""
    t = time.time()
    while time.time() - t < limit:
        s = status(c, r)
        if s.get("up") and s.get("down_ms") is None:
            return True
        time.sleep(0.5)
    return False


def last_hop(lines, stamps):
    """How many messages LabLink published here that this consumer did not
    get: by the numbers its own DDS trace shows for each publisher, between
    the first and the last one it read. `stamps`: topic -> what it read, by
    the time of publication."""
    names, seen, at, first, top = {}, collections.defaultdict(dict), {}, {}, {}
    for l in lines:
        if m := WIRE.search(l):
            th, s, ns, w, n, new, topic = m.groups()
            if new:
                names[new] = topic
            elif w:
                if w in names and at.get(th):
                    seen[w][at[th]] = int(n)
                if w in names:
                    first[w], top[w] = min(first.get(w, int(n)), int(n)), max(top.get(w, 0), int(n))
            else:
                at[th] = int(s) * 10**9 + int(ns) if s else None
    out = collections.Counter()
    for w, v in seen.items():
        have = {v[x] for x in stamps.get(names[w], ()) if x in v}
        if have:
            out[names[w]] += max(have) - min(have) + 1 - len(have)
    return out, {names[w]: len(v) for w, v in seen.items() if names[w] in CLIP}


def round_(c, r, act, tag, sec=40, wait=7):
    at = time.time() + wait; exe = str(Path(c.overlay).parent / "lib/llcamp/consumer"); spec = " ".join(f"{t}={x['type']}{'' if x['reliable'] else ':be'}" for t, x in CLIP.items())
    # The consumer starts before `at` and counts at once: its first message is the first LabLink counts for it.
    run = f"rm -f /tmp/wire; export CYCLONEDDS_URI=\"${{CYCLONEDDS_URI:+$CYCLONEDDS_URI,}}<Tracing><Category>trace</Category><OutputFile>/tmp/wire</OutputFile></Tracing>\"; exec env LLCAMP_TRACE=1 LLCAMP_DEPTH=5000 {exe} {at - 3:.3f} {sec + 6} {spec}"
    polls, stop = [], threading.Event()

    def poll():  # what a person would see
        while not stop.is_set():
            polls.append((round(time.time(), 2), status(c, r))); stop.wait(1)
    with cf.ThreadPoolExecutor(4) as ex:
        before = status(c, r); f = ex.submit(c.ll, "ros", "exec", r.short, "--", "bash", "-c", run, timeout=300); g = ex.submit(c.ll, "ros", "exec", r.short, "--", "python3", "/tmp/o.py", tag, f"{at}", str(sec)); ex.submit(poll)
        time.sleep(max(0, at + sec * 0.4 - time.time())); act(); acted = time.time(); time.sleep(max(0, at + sec + 1.5 - time.time())); o, cmd = f.result().stdout.splitlines(), g.result().stdout.splitlines()
        time.sleep(6); after = status(c, r); stop.set()
    wire = c.on("grep -aE ': (DATA|SEDP ST0|INFOTS|HDR)' /tmp/wire | grep -av ': data('; rm -f /tmp/wire", check=False).stdout.splitlines()
    got, stamps = {t: [] for t in CLIP}, {t: [] for t in CLIP}
    for l in o:
        if l.startswith("M "):
            _, t, n, h, ns, src = l.split(); got[t].append((int(n), h, int(ns))); stamps[t].append(int(src))
    pub = {t: [] for t in CLIP}
    for l in r.on("tail -n 140000 /tmp/pub.log").stdout.splitlines()[1:]:
        f = l.split()
        if len(f) == 5 and (at - 6) * 1e9 <= int(f[3]) <= (at + sec + 8) * 1e9:
            pub[f[0]].append((int(f[3]), int(f[1]), int(f[4])))
    if not any(got.values()):
        return dict(error=str(o[-3:])), None
    end = max(x[2] for v in got.values() for x in v) / 1e9; res = {}
    for t, x in CLIP.items():
        # From the first message read on, two seconds before the end at the latest.
        first = min((x[2] for x in got[t]), default=int(at * 1e9)) / 1e9; res[t] = recorded.compare([b for _, b in x["rows"]], got[t], pub[t], first, end)
    hop, seen = last_hop(wire, stamps); d = lambda k: after.get(k, 0) - before.get(k, 0); downs = [t for t, s in polls if not s.get("up")]
    missing = {t: x["missing"] for t, x in res.items() if x["missing"]}; faults = {t: [x["not_recorded"], x["twice"], x["out_of_order"]] for t, x in res.items() if x["not_recorded"] or x["twice"] or x["out_of_order"]}
    sent = {int(f[1]): (float(f[2]), int(f[3])) for l in cmd if (f := l.split())[:1] == ["C"]}; came = [l.split() for l in r.on(f"grep '^{tag} ' /tmp/sink.log; true").stdout.splitlines()]; ids = [int(x[1]) for x in came]; age = [float(x[3]) - float(x[2]) for x in came]
    heard = {i for i, (_, k) in sent.items() if k}; gone = sorted(set(sent) - set(ids)); broke = d("interruptions") > 0
    # Published while the connection was down, by its own account: from the
    # last sign of the other end until it was up again.
    out = []
    if broke:  # LabLink ends the gap 3 s after the session began
        out = [((s.get("since_ms") or 0) / 1e3 + 3 - (s.get("uncounted_ms", 0) - a.get("uncounted_ms", 0)) / 1e3 - 0.3, (s.get("since_ms") or 0) / 1e3 + 3.3) for (_, a), (_, s) in zip([(0, before)] + polls, polls) if s.get("interruptions", 0) > a.get("interruptions", 0)]
    down = lambda t: any(a <= t <= b for a, b in out)
    lost_all = sum(missing.values()); in_break = 0; outside = {}
    if broke:
        for t in res:  # each missing one: was it published then?
            k = sum(down(x[2] / 1e9) for x in res[t]["missing_all"]); in_break += k; outside[t] = res[t]["missing"] - k - hop[t]
    cmd_break = [i for i in gone if down(sent[i][0])]
    s = dict(published=sum(x["published"] for x in res.values()), arrived=sum(x["arrived"] for x in res.values()), missing=lost_all, by_topic=missing, faults=faults, last_hop=sum(hop.values()), last_hop_by=dict(+hop),
             reported=d("dropped") - d("commands_lost"), unknown=d("unknown") - d("commands_unknown"), delivered=d("delivered") - d("commands_confirmed"), interruptions=d("interruptions"), uncounted_ms=d("uncounted_ms"), published_while_interrupted=in_break, before_link=d("lost_before"), on_link=d("lost_link"), late=d("lost_late"),
             uncounted=after.get("uncounted"), said=[p for p in {str(s.get("unsupported")) for _, s in polls} if p != "[]"], link_full=any(s.get("link_full") for _, s in polls), seconds_down=len(downs), across_publishers=res["/tf"]["across_publishers"] if "/tf" in res else None,
             commands=dict(sent=len(sent), heard=len(heard), arrived=len(set(ids)), twice=len(ids) - len(set(ids)), out_of_order=ids != sorted(ids), oldest_s=round(max(age, default=0), 3), stale=sum(a > 1.3 for a in age), missing=len(gone), while_interrupted=len(cmd_break), lost=d("commands_lost"), unknown=d("commands_unknown"), read=d("commands_read"), confirmed=d("commands_confirmed"), pending=after.get("commands_pending")))
    m = s["commands"]; rest = lost_all - s["last_hop"] - s["reported"] - in_break
    s["unexplained"] = rest; left = [i for i in gone if i not in cmd_break]
    # DDS had told the operator's program that nobody listened: no one's loss,
    # though LabLink counts it when it learns the publisher's numbers.
    # If one that was heard is missing, nothing is excused by that.
    deaf = sum(i not in heard for i in left); m["nobody_listened"] = deaf; x = len(left) - m["lost"] - m["unknown"]; m["unexplained"] = x if x < 0 or len(left) > deaf or x > (100 if broke else 5) else 0; m["heard_and_gone"] = len(left) - deaf
    exact = rest == 0 and m["unexplained"] == 0 and not s["unknown"] and not m["unknown"]; s["exact"] = exact and not broke
    # Missing beyond every count: never. More counted than missing: only when
    # interrupted (the last count of a session includes what came before the
    # consumer's first and after its last message). LabLink never claims a
    # delivery that did not happen.
    s["claimed_too_much"] = [max(0, m["confirmed"] - len(set(ids))), max(0, s["arrived"] + s["last_hop"] - s["delivered"])]
    # When it was interrupted, by topic: outside of that time none is missing.
    s["outside"] = {t: v for t, v in outside.items() if v > 0}
    ok = (rest == 0 or broke and -2000 < rest <= 0) and (not broke or not s["outside"] and not m["heard_and_gone"]) and m["confirmed"] <= len(set(ids)) and (broke or -5 <= s["delivered"] - s["arrived"] - s["last_hop"] <= 30000) and len(heard) > 300 and len(set(ids)) > 300 and (m["unexplained"] == 0 or m["unexplained"] < 0 and (m["unknown"] > 0 or broke)) and not faults and not (m["twice"] or m["stale"] or m["out_of_order"]) and not s["uncounted"] and m["pending"] in (0, None) and len(sent) > 600
    raw = dict(at=at, acted=acted, polls=polls, cmd=cmd, sink=came, got=got, pub=pub, wire_seen=seen, before=before, after=after)
    return dict(ok=ok, **s), raw


def stall(m, sec, pattern="^python3 -c .*_lablink_relay_"):
    p = m.on(f"pgrep -f '{pattern}' | head -1").stdout.strip(); assert p; m.on(f"kill -STOP {p}; sleep {sec}; kill -CONT {p}")


def burn(ms, sec):
    """Many busy programs beside LabLink's, on each of these machines."""
    parallel(lambda m: m.on(f"for i in $(seq 12); do timeout {sec} sh -c 'while :; do :; done' & done; wait; true", timeout=sec + 30), ms, 4)


def cut(c, r, sec):
    c.link("loss 100%"); r.on(f"iptables -A OUTPUT -d {c.ip} -j DROP", root=True); time.sleep(sec); c.link(None); r.on(f"iptables -D OUTPUT -d {c.ip} -j DROP", root=True)


def weak(c, r, sec, spec):
    c.link(spec); r.link(spec); time.sleep(sec); c.link(None); r.link(None)


EVENTS = {
    "quiet": lambda c, r: None, "CPU contention, both ends, 15 s": lambda c, r: burn([c, r], 15),
    "robot's end still 0.3 s": lambda c, r: stall(r, .3), "robot's end still 1 s": lambda c, r: stall(r, 1), "robot's end still 3 s": lambda c, r: stall(r, 3), "robot's end still 50 ms, 10 times": lambda c, r: [(stall(r, .05), time.sleep(.5)) for _ in range(10)],
    "this end still 1 s": lambda c, r: stall(c, 1), "this end still 5 s": lambda c, r: stall(c, 5),
    "network stall 0.5 s": lambda c, r: cut(c, r, .5), "network stall 2 s": lambda c, r: cut(c, r, 2), "network stall 6 s": lambda c, r: cut(c, r, 6), "path gone for 15 s": lambda c, r: cut(c, r, 15),
    "weak link 12 s": lambda c, r: weak(c, r, 12, "delay 40ms 15ms loss 3%"), "slow link 12 s": lambda c, r: weak(c, r, 12, "delay 20ms rate 4mbit"),
    "SSH session dropped": lambda c, r: r.drop_ssh(c.ip) or sys.exit("no session"), "daemon killed": lambda c, r: (c.on("pkill -9 lablinkd; true"), time.sleep(2), c.daemon()), "robot's end killed": lambda c, r: r.on("pkill -9 -f '^python3 -c .*_lablink_relay_'"),
}


def main():
    global CLIP
    LEN, CLIP = recorded.load(A.clip); A.out.mkdir(parents=True, exist_ok=True); clean(); budget(12, 12); net = Net(); bad = n = 0; events = [e for e in EVENTS if not A.only or any(w in e for w in A.only.split("|"))]
    r = Robot(net, "go2", 11, domain=41, cpus=3, mem="3g"); r.ros(f"/ws/install/lib/llcamp/player /w/{Path(A.clip).name} --split /tf --keep >(exec cat >>/tmp/pub.log) --ros-args -r __node:=go2_replay", "player"); r.on(f"cat > /tmp/s.py <<'X'\n{SINK}\nX"); r.ros("python3 /tmp/s.py", "sink")
    c = Client(net, 1, "humble", [r], A.bin, cpus=3, mem="4g"); c.on(f"cat > /tmp/o.py <<'X'\n{SEND}\nX"); c.ready(r); v = c.connect(r, "--allow", "relay", "--for", "24h", "--via", "relay", "--send", "/sim_cmd"); assert v["_rc"] in (0, 10), v["summary"]; time.sleep(4)
    end = time.time() + A.hours * 3600 if A.hours else None; rng = random.Random(A.seed)
    while (time.time() < end) if end else n < (A.rounds or len(events)):
        if n % len(events) == 0:
            order = events[:]; rng.shuffle(order)
        e = order[n % len(events)]; n += 1; others = round(others_cores(1), 1); raw = None
        assert settled(c, r), "the relay did not come back"  # the event before is over
        try:
            d, raw = round_(c, r, lambda: EVENTS[e](c, r), f"r{n}x{secrets()}")
        except Exception as x:
            d = dict(error=repr(x)[:600])
        ok = d.get("ok", False); bad += not ok; m = d.get("commands", {})
        with open(A.out / "rounds.jsonl", "a") as f:
            f.write(json.dumps(dict(t=round(time.time(), 1), n=n, event=e, others_cores=others, **{"ok": False, **d})) + "\n")
        if raw and not (d["ok"] and d["exact"]) and sum(x.stat().st_size for x in A.out.glob("raw-*")) < 3e9:
            with gzip.open(A.out / f"raw-{n:04}.json.gz", "wt", compresslevel=3) as f:
                json.dump(raw, f)
        print(f"{time.strftime('%H:%M:%S')} {'ok  ' if ok else 'FAIL'} {e:34} missing {d.get('missing')}: LabLink counts {d.get('reported')}, last hop {d.get('last_hop')}, interrupted {d.get('published_while_interrupted')}, unknown {d.get('unknown')}, UNEXPLAINED {d.get('unexplained')} | commands {m.get('arrived')}/{m.get('sent')}, lost {m.get('lost')}, interrupted {m.get('while_interrupted')}, unknown {m.get('unknown')}, UNEXPLAINED {m.get('unexplained')}, twice {m.get('twice')}, stale {m.get('stale')} | others {others} cores {d.get('error') or ''}{'' if ok else ' ' + json.dumps({k: d.get(k) for k in ('by_topic', 'faults', 'last_hop_by', 'uncounted')})}", flush=True)
        r.on("tail -n 200000 /tmp/pub.log > /tmp/p2 && cat /tmp/p2 > /tmp/pub.log")
    clean(); print(f"{n - bad} of {n} rounds: every message accounted for"); sys.exit(bool(bad))


def secrets():
    import secrets as s
    return s.token_hex(3)


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out", type=Path); p.add_argument("clip"); p.add_argument("--hours", type=float); p.add_argument("--rounds", type=int); p.add_argument("--only"); p.add_argument("--seed", type=int, default=7); A = p.parse_args(); main()
