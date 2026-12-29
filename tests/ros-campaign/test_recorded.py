#!/usr/bin/env python3
"""The checker itself (recorded.compare): it must find each fault put into
recorded data, and none where there is none. One kind of fault at a time: a
lost message and a doubled one with the same bytes cannot be told from none.

  test_recorded.py CLIP [TOPIC ...]
"""
import random
import sys

import recorded

L, T = recorded.load(sys.argv[1]); LN = int(L * 1e9); START = 1_798_155_000_000_000_000; bad = 0


def run(rows, hs, seed, fault, split=False, loops=4):
    """Published over and over as the player does, delivered in order after
    18 ms and more; then the fault. Returns what was found and what was done."""
    g = random.Random(seed); begin = START + LN + g.randrange(LN); pub, got, last, done = [], [], 0, 0
    for l in range(loops):
        for k, (t, b) in enumerate(rows):
            p = START + l * LN + t + g.randrange(60000); w = len(b) if split else 0; pub.append((p, k, w)); at = max(last + 1000, p + 18_300_000 + int(g.expovariate(1 / 2e6)) + (g.randrange(40_000_000) if g.random() < .003 else 0)); last = at
            if begin <= at < begin + 35e9:
                got.append((len(b), hs[k], at))
    n = len(got); edge = min(400, n // 6); first = min(100, n // 6)
    if fault == "missing":
        gone = set(); a = g.randrange(first, n - edge); gone |= set(range(a, a + g.randrange(1, min(60, edge)))); gone |= {g.randrange(first // 2, n - edge) for _ in range(5)}; done = len(gone); got = [x for i, x in enumerate(got) if i not in gone]
    if fault == "twice":
        for i in sorted(g.sample(range(first // 2, n - edge), 5), reverse=True):
            got.insert(i + 1, (*got[i][:2], got[i][2] + 500)); done += 1
    if fault == "swapped":
        for i in range(first, n - edge, n // 6):
            if got[i][:2] != got[i + 1][:2]:
                a, b = got[i], got[i + 1]; got[i], got[i + 1] = b, (*a[:2], b[2] + 1000); done += 1
    if fault == "changed":
        got[n // 2] = (got[n // 2][0], "0" * 16, got[n // 2][2]); done = 1
    return recorded.compare([b for _, b in rows], got, pub, begin / 1e9, begin / 1e9 + 35), done


for t in sys.argv[2:] or [t for t in T if len(T[t]["rows"]) > 20]:
    rows = T[t]["rows"]; hs = recorded.hashes([b for _, b in rows]); said = []
    for fault, key in ((None, None), ("missing", "missing"), ("twice", "twice"), ("swapped", "out_of_order"), ("changed", "not_recorded")):
        for seed in range(6):
            r, n = run(rows, hs, seed, fault); found = {k: r[k] for k in ("missing", "twice", "out_of_order", "not_recorded")}; want = dict.fromkeys(found, 0)
            if key:
                want[key] = n
            if fault == "changed":
                want["missing"] = 1  # the true one did not arrive
            if found != want:
                bad += 1; said.append((fault, seed, found, want))
    print(f"{'FAIL' if said else 'ok  '} {t}: 30 runs {said[:4]}", flush=True)
if "/tf" in T:
    rows = T["/tf"]["rows"]; r, _ = run(rows, recorded.hashes([b for _, b in rows]), 1, None, split=True); fine = r["publishers"] == 2 and not (r["missing"] or r["twice"] or r["out_of_order"]); bad += not fine; print("ok  " if fine else "FAIL", "/tf from two publishers", {k: r[k] for k in ("publishers", "across_publishers", "missing", "out_of_order")})
sys.exit(bool(bad))
