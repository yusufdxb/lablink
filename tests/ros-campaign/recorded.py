#!/usr/bin/env python3
"""Recorded hardware data, unchanged, through LabLink: is every message that
arrives one that was recorded, bit for bit, stamps included, and once?

  recorded.py BIN OUT.json CLIP [CLIP ...] [--seconds 60]

The clips come from extract.py (sensor topics only). The player publishes the
recorded bytes at the recorded times with the recorded reliability; the
client hashes what it gets, and each hash is looked up in the clip. Clocks:
one computer, so the time from publishing to arrival is exact.
"""
import argparse
import bisect
import collections
import struct
import sys

from camp import *

T = {**TYPES, "/tf": "tf2_msgs/msg/TFMessage", "/odom": "nav_msgs/msg/Odometry", "/camera/image_raw/compressed": "sensor_msgs/msg/CompressedImage"}
WAYS = [("direct", "humble", []), ("direct", "none", []), ("relay", "humble", ["--allow", "relay", "--for", "2h", "--via", "relay"]), ("relay", "none", ["--allow", "relay", "--for", "2h", "--via", "relay"])]

SLACK_NS = 10_000_000


def load(p):
    f = open(p, "rb"); s = lambda: f.read(struct.unpack("<I", f.read(4))[0]).decode(); assert s() == "LLCLIP1"
    n, k = struct.unpack("<QI", f.read(12)); out = {}
    for _ in range(k):
        name, ty = s(), s(); rel, tl, st, m = struct.unpack("<BBBI", f.read(7)); rows = []
        for _ in range(m):
            t, l = struct.unpack("<QI", f.read(12)); rows.append((t, f.read(l)))
        out[name] = dict(type=ty, reliable=bool(rel), stamped=bool(st), rows=rows)
    return n / 1e9, out


def hashes(rows):
    """By the campaign's own C++ (Python is too slow for a point cloud)."""
    import tempfile
    exe = WORK / "fnv"
    if not exe.exists():
        src = '#include <cstdio>\n#include <cstdint>\n#include <vector>\nint main(){uint32_t n;std::vector<uint8_t> b;while(fread(&n,4,1,stdin)==1){b.resize(n);if(n&&fread(b.data(),1,n,stdin)!=n)return 1;uint64_t h=1469598103934665603ull;for(auto x:b)h=(h^x)*1099511628211ull;printf("%016lx\\n",(unsigned long)h);}}'
        subprocess.run(["g++", "-O2", "-x", "c++", "-", "-o", str(exe)], input=src, text=True, check=True)
    r = subprocess.run([str(exe)], input=b"".join(struct.pack("<I", len(b)) + b for b in rows), capture_output=True, check=True)
    return r.stdout.decode().split()


def align(P, R, times, at, slack=SLACK_NS):
    """What became of each message of ONE publisher, by order alone.

    `P`: contents (any hashable) as published, `R`: as received, both in
    order; `times`, `at`: when. A recording holds identical messages, so a
    single one says little; the run they stand in does: whenever `R` departs
    from `P`, the explanation is taken after which the following messages fit
    best. Returns for each received one (its number in P, or None if nobody
    published it; "ok", "twice" or "late"), and the numbers never received."""
    where = collections.defaultdict(list)
    for j, c in enumerate(P):
        where[c].append(j)

    def fits(i, j, n=12):
        return sum(1 for k in range(n) if i + k < len(R) and j + k < len(P) and R[i + k] == P[j + k])
    out, gaps = [], collections.OrderedDict()
    if not R:
        return out, []
    # Where it begins: the place after which most fits, published before.
    first = next((i for i, c in enumerate(R) if c in where), None)
    if first is None:
        return [(None, "unknown")] * len(R), []
    j = max((x for x in where[R[first]] if times[x] <= at[first] + slack), key=lambda x: (fits(first, x, 60), x), default=where[R[first]][0]); begin = j
    # If everything received can be had from what was published just by
    # leaving some out, in order and none before it was published, then
    # nothing was doubled or overtaken: identical messages prove no more.
    k, plain = begin, []
    for i, c in enumerate(R):
        w = where.get(c, ()); q = bisect.bisect_left(w, k)
        if q == len(w) or times[w[q]] > at[i] + slack:
            break
        plain.append((w[q], "ok")); k = w[q] + 1
    else:
        have = {x for x, _ in plain}; return plain, [x for x in range(begin, k) if x not in have]
    for i, c in enumerate(R):
        if j < len(P) and P[j] == c and times[j] <= at[i] + slack:
            out.append((j, "ok")); j += 1; continue
        if c not in where:
            out.append((None, "unknown")); continue
        w = where[c]; k = bisect.bisect_left(w, j); best = (-1, None, None)
        for x in w[k:k + 20]:  # some in between are missing, for now
            if times[x] <= at[i] + slack:
                # The next one may be the one it overtook.
                best = max(best, (max(fits(i + 1, x + 1), fits(i + 2, x + 1) - 1) + 0.5, x, "ok"), key=lambda y: y[0])
        stay = fits(i + 1, j)
        old = [x for x in w[max(0, k - 20):k] if x in gaps]
        if old:  # one that was missing: behind later ones
            best = max(best, (stay + 0.7, old[0], "late"), key=lambda y: y[0])
        elif k:
            best = max(best, (stay, w[k - 1], "twice"), key=lambda y: y[0])
        if best[1] is None:
            out.append((None, "unknown")); continue
        _, x, kind = best; out.append((x, kind))
        if kind == "ok":
            for y in range(j, x):
                gaps[y] = 1
            j = x + 1
        elif kind == "late":
            del gaps[x]
    return out, [x for x in gaps if x >= begin]


def compare(raw, g, pub, start, end):
    """`raw`: the recorded messages; `g`: (length, hash, ns) as received;
    `pub`: (ns, number in the clip[, publisher]) as published. Three things
    are told apart: the order of each publisher's own messages (which DDS
    and LabLink must keep), the order between publishers (nobody promises
    it), and the stamps inside the messages (as recorded, in order or not)."""
    tables = {}
    for n in {n for n, _, _ in g}:
        d = collections.defaultdict(list)
        for k, b in enumerate(raw):
            tail = -len(b) % 4
            forms = {b[:n]} if len(b) >= n else set()
            if tail and n == len(b) + tail:
                # DDS sends multiples of four bytes: zeros behind the end,
                # their number in the header's last byte or not.
                forms |= {b + bytes(tail), b[:3] + bytes([tail]) + b[4:] + bytes(tail)}
            for x in forms:
                d[x].append(k)
        tables[n] = {h: v[0] for h, v in zip(hashes(list(d)), d.values())}
    # One name for all recorded messages with the same bytes.
    name, same = [], {}
    for k, b in enumerate(raw):
        name.append(same.setdefault(b, k))
    who = collections.defaultdict(list)
    for x in pub:
        who[x[2] if len(x) > 2 else 0].append(x)
    got = [(name[k] if (k := tables[n].get(h)) is not None else None, ns) for n, h, ns in g]
    owner = {name[k]: w for w, v in who.items() for _, k, *_ in v}
    lat, gaps, order = [], [], []; count = collections.Counter(); missing = []; sent = 0
    for w, v in who.items():
        mine = [x for x in got if owner.get(x[0], w) == w]
        r, lost = align([name[k] for _, k, *_ in v], [c for c, _ in mine], [x[0] for x in v], [ns for _, ns in mine]); last = None
        # The ends: published after the first and before the last that arrived.
        inside = [i for i, x in enumerate(v) if start * 1e9 <= x[0] < end * 1e9]; sent += len(inside); seen = {j for j, _ in r}
        if inside and not any(j in seen for j in inside):
            lost = inside
        elif inside:
            top = max(j for j in seen if j is not None); low = min(j for j in seen if j is not None)
            # Two seconds before the end nothing is still under way.
            lost = sorted(set(lost) | {j for j in inside if j > top and v[j][0] < end * 1e9 - 2e9} | {j for j in inside if j < low and v[j][0] > start * 1e9 + 1e9})
        missing += [[w, j, v[j][0]] for j in lost]
        for (j, kind), (_, ns) in zip(r, mine):
            count[kind] += 1
            if j is None:
                continue
            q = v[j][0]; lat.append((ns - q) / 1e6); order.append((ns, q))
            if last:
                gaps.append(abs((ns - last[0]) - (q - last[1])) / 1e6)
            last = (ns, q)
    order.sort(key=lambda x: x[0]); across = sum(a[1] > b[1] for a, b in zip(order, order[1:])) if len(who) > 1 else 0
    lat.sort(); gaps.sort(); p = lambda v, x: round(v[min(len(v) - 1, int(x * len(v)))], 3) if v else None
    return dict(published=sent, arrived=len(g), share=round(len(g) / max(1, sent), 4), missing=len(missing), missing_all=missing, not_recorded=count["unknown"], twice=count["twice"], out_of_order=count["late"], across_publishers=across, publishers=len(who),
                recorded_lengths=sorted({len(b) for b in raw})[:2], received_lengths=sorted(tables)[:2],
                ms_p50=p(lat, .5), ms_p95=p(lat, .95), ms_p99=p(lat, .99), ms_max=p(lat, 1), spacing_error_ms_p95=p(gaps, .95), mbit_s=round(sum(n for n, _, _ in g) * 8 / 1e6 / (end - start), 3))


def one(net, clip, i, way, kind, args, seconds):
    length, topics = load(clip); names = list(topics); r = Robot(net, f"r{i}", 10 + i, domain=50 + i, cpus=3, mem="2g"); c = Client(net, i, kind, [r], A.bin, cpus=3, mem="1500m")
    try:
        r.on("rm -f /tmp/pub.log"); r.ros(f"/ws/install/lib/llcamp/player /w/{Path(clip).name} --split /tf --keep /tmp/pub.log --ros-args -r __node:=go2_replay", "player"); time.sleep(3); c.ready(r); v = c.connect(r, *args)
        if v["_rc"] not in (0, 10):
            return dict(clip=Path(clip).name, way=way, client=kind, error=v["summary"], state=v["state"])
        others = quiet(); at = time.time() + 6; exe = str(Path(c.overlay).parent / "lib/llcamp/consumer")
        spec = [f"{t}={topics[t]['type']}{':stamped' if topics[t]['stamped'] else ''}{'' if topics[t]['reliable'] else ':be'}" for t in names]
        use = lambda: (time.time(), r.cpu(), c.cpu(), r.bytes(), r.mem(), c.mem())
        with cf.ThreadPoolExecutor(1) as ex:
            f = ex.submit(lambda: (time.sleep(max(0, at - time.time())), use(), time.sleep(seconds), use())[1::2])
            o = c.ll("ros", "exec", r.short, "--", "env", "LLCAMP_TRACE=1", exe, f"{at:.3f}", str(seconds), *spec, timeout=seconds + 120).stdout.splitlines(); u0, u1 = f.result()
        time.sleep(1.5); end = json.loads([l for l in o if l.startswith('{"start"')][0]); got = collections.defaultdict(list)
        for l in o:
            if l.startswith("M "):
                _, t, n, h, ns = l.split()[:5]; got[t].append((int(n), h, int(ns)))
        pub = collections.defaultdict(list)
        for l in r.on("cat /tmp/pub.log").stdout.splitlines():
            f = l.split()
            if len(f) == 5:
                pub[f[0]].append((int(f[3]), int(f[1]), int(f[4])))
        out = {}
        for t in names:
            out[t] = dict(recorded_hz=round(len(topics[t]["rows"]) / length, 1), **compare([b for _, b in topics[t]["rows"]], got[t], pub[t], end["start"], end["end"]))
        for x in out.values():
            x["missing_at"] = x.pop("missing_all")[:20]
        dt = u1[0] - u0[0]; st = (c.ros("status", r.short).get("connections") or [{}])[0].get("relay") or {}
        return dict(clip=Path(clip).name, way=way, client=kind, state=v["state"], environment=(v["environment"] or {}).get("runtime"), late=end["late"], others_cores=others, topics=out, robot_cores=round((u1[1] - u0[1]) / 1e6 / dt, 3), client_cores=round((u1[2] - u0[2]) / 1e6 / dt, 3),
                    robot_mb=u1[4] >> 20, client_mb=u1[5] >> 20, wire_mbit_s=round((u1[3][1] - u0[3][1]) * 8 / 1e6 / dt, 2), relay_dropped=st.get("dropped"), relay_dropped_by=st.get("dropped_by"))
    finally:
        c.close(); r.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out"); p.add_argument("clips", nargs="+"); p.add_argument("--seconds", type=int, default=60); p.add_argument("--jobs", type=int, default=2); A = p.parse_intermixed_args()
    clean(); budget(14, 14); net = Net(); rows, bad = [], 0; todo = [(c, *w) for c in A.clips for w in WAYS]
    for v in parallel(lambda x: one(net, x[1][0], x[0], *x[1][1:], A.seconds), list(enumerate(todo, 1)), A.jobs):
        rows.append(v); Path(A.out).write_text(json.dumps(rows, indent=1)); print("==", v["clip"], v["way"], v["client"], v.get("error") or "", {k: v.get(k) for k in ("state", "late", "robot_cores", "client_cores", "robot_mb", "client_mb", "wire_mbit_s", "relay_dropped")})
        for t, x in v.get("topics", {}).items():
            fine = not (x["not_recorded"] or x["twice"] or x["out_of_order"] or x["missing"]); bad += not fine
            print(f"  {'ok  ' if fine else 'FAIL'} {t:30} {x['arrived']:6}/{x['published']:<6} changed {x['not_recorded']} twice {x['twice']} order {x['out_of_order']}  ms p50 {x['ms_p50']} p95 {x['ms_p95']} p99 {x['ms_p99']} max {x['ms_max']}  spacing {x['spacing_error_ms_p95']}  {x['mbit_s']} Mbit/s", flush=True)
        bad += bool(v.get("error") or v.get("late"))
    clean(); sys.exit(bool(bad))
