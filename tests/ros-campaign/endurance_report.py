#!/usr/bin/env python3
"""Summary of endurance.py: rounds by event, what failed and what else was
going on then, commands, latency, and whether anything grows with time.

  endurance_report.py OUTDIR
"""
import collections
import json
import sys
from pathlib import Path

d = Path(sys.argv[1]); read = lambda f: [json.loads(l) for l in open(d / f) if l.strip()]
rows = read("rounds.jsonl"); rounds = [r for r in rows if r["kind"] == "round"]; use = read("usage.jsonl"); t0 = min(r["t"] for r in use); hours = (max(r["t"] for r in use) - t0) / 3600
print(f"{hours:.1f} h, {len(rounds)} rounds, {sum(r['ok'] for r in rounds)} passed; connects that failed: {sum(r['kind'] == 'connect-failed' for r in rows)}")
ev = collections.defaultdict(list); [ev[(r["way"], r["event"])].append(r) for r in rounds]
for k, v in sorted(ev.items()):
    b = sorted(x for r in v for x in (r.get("back_s") or {}).values() if x is not None); print(f"  {k[0]:7}{k[1]:36}{sum(r['ok'] for r in v):4}/{len(v):<4} back within s: median {b[len(b) // 2] if b else '-'} max {b[-1] if b else '-'}   needed a connect: {sum('needed_connect' in r for r in v)}")
s = [r["steering"]["commands"] for r in rounds if "steering" in r]; print("commands:", {k: sum(x[k] for x in s) for k in ("sent", "arrived", "twice", "unknown", "out_of_order", "late_1s")}, "| goals reached:", sum(r["steering"]["seconds"] is not None for r in rounds if "steering" in r), "of", len(s))
m = [r["data"] for r in rounds if "arrived" in r.get("data", {})]; print("data: arrived", sum(x["arrived"] for x in m), "of", sum(x["published"] for x in m), "| changed, twice, out of order:", [sum(w[i] for x in m for w in x["wrong"].values()) for i in range(3)])
print("complete at first look:", sum("data_first" not in r for r in rounds), "of", len(rounds))
print("missing: direct", sum(sum(x.get("missing", {}).values()) for r in rounds if r["way"] == "direct" for x in [r["data"]]), "| relay", sum(sum(r["data"].get("missing", {}).values()) for r in rounds if r["way"] == "relay"), "of which reported", {k: sum((r["data"].get("said") or {}).get(k) or 0 for r in rounds) for k in ("dropped", "unknown", "last_hop")}, "| rounds with a silent loss:", sum(bool(r["data"].get("silent")) for r in rounds))
for r in rounds:
    if not r["ok"]:
        others = [f"{o['client'].split('-')[1]} {o['event']}" for o in rounds if o is not r and o["way"] == "direct" and o["t"] - o["seconds"] < r["t"] and o["t"] > r["t"] - r["seconds"]]
        why = r.get("exception") or {k: v for k, v in (("data", None if r["data"]["ok"] else {x: r["data"].get(x) for x in ("low", "wrong", "late", "error")}), ("steering", None if r["steering"]["ok"] else r["steering"]), ("needed_connect", r.get("needed_connect"))) if v}
        print(f"  FAILED {(r['t'] - t0) / 3600:5.2f} h {r['client']} {r['event']} (others' cores {r['others_cores']}, direct clients then: {others}): {json.dumps(why)[:500]}")
print("growth, median of the first and the last fifth of the time:")
for name in sorted({r["machine"] for r in use if "mb" in r}):
    v = [r for r in use if r["machine"] == name and "mb" in r]; n = max(1, len(v) // 5); med = lambda q, k: (lambda z: z[len(z) // 2] if z else None)(sorted(r[k] for r in q if r.get(k) is not None))
    print(f"  {name:20}" + "  ".join(f"{k} {med(v[:n], k)}->{med(v[-n:], k)}" for k in ("mb", "daemon_kb", "daemon_threads", "daemon_files", "relays", "relay_kb", "all_processes", "zombies", "state_kb") if med(v, k) is not None))
c = [r for r in use if r["machine"] == "computer"]; print("computer: others' cores median", sorted(r["others_cores"] for r in c)[len(c) // 2], "max", max(r["others_cores"] for r in c), "| throttled s", c[-1]["throttled_s"])
for r in rows:
    if r["kind"] == "end":
        print("at the end:", {k: v for k, v in r.items() if k not in ("history", "t", "kind")})
