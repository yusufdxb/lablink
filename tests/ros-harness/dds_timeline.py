#!/usr/bin/env python3
"""What the two traces of one connect (realconnect.py) say about LabLink's
message test: when each end announced itself, when the other end got it, when
the endpoints were known, when the first test message left and arrived.

  dds_timeline.py OUTDIR NUMBER [-v]
"""
import gzip
import json
import sys
from pathlib import Path

d, n = Path(sys.argv[1]), int(sys.argv[2]); row = next(r for r in map(json.loads, open(d / "connects.jsonl")) if r["n"] == n)
off, t0 = row["clock"][0], row["start"]; ev = []
for side in ("near", "far"):
    for l in gzip.open(next(d.glob(f"{n:02}-*-{side}.gz")), "rt"):
        f = l.split(" ")
        if len(f) < 6 or not f[0][:1].isdigit():
            continue
        t = float(f[0]) - (off if side == "far" else 0) - t0; ev.append((round(t, 3), side, f[1], f[2], f[3], int(f[4]), f[5], [x.strip() for x in f[6:]]))
ev.sort(key=lambda e: e[0]); KIND = {"000100c2": "SPDP", "000003c2": "SEDP-writers", "000004c2": "SEDP-readers", "000200c2": "liveliness"}
first = {}
# "near out": left this computer; "far in": handed to the far programs; and back.
for t, side, way, sp, dp, size, who, subs in ev:
    for s in subs:
        if s.startswith("DATA"):
            k, w = s.split(":")[0], s.split(":")[1].split("#")[0]; kind = KIND.get(w, "user " + w)
            first.setdefault((who[:16], kind), {}).setdefault(f"{side} {way}", []).append(t)
print(row["kind"], row["state"], row["delivery"])
# A participant announces itself; the here end's test sends to the far end.
for (who, kind), v in sorted(first.items(), key=lambda x: min(min(y) for y in x[1].values())):
    print(f"  {who} {kind:14}", "  ".join(f"{k}: {len(x)}x from {x[0]:.2f}" + (f" then {[round(y, 1) for y in x[1:6]]}" if kind == "SPDP" else "") for k, x in sorted(v.items(), key=lambda z: z[1][0])))
odd = [e for e in ev if e[2] in ("BUSY", "REFUSED")]; print("  busy or refused:", odd[:5])
if "-v" in sys.argv:
    for e in ev:
        print(e)
