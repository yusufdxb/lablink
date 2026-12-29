#!/usr/bin/env python3
"""Direct connects one after another between this computer and one real
machine, with a trace of every datagram on both ends.

  realconnect.py BIN OUTDIR --count 30 (and the options of realdds.py)

Three kinds take turns: "again" (disconnect, connect), "fresh" (the robot's
node and this computer's LabLink are new) and "carrier" (the network path is
torn down and built up as well). Stops at the first failure with --stop.
"""
import argparse
import base64
import gzip
import sys

import realdds as R
from realdds import *


def far_trace(far):
    o = far.run(f"[ -s {far.w}/trace.log ] && tail -c 4000000 {far.w}/trace.log | gzip -c | base64 -w0; true", timeout=120).split(); return gzip.decompress(base64.b64decode(o[-1])).decode(errors="replace") if o else ""


def main():
    A.out.mkdir(parents=True, exist_ok=True); far = Far(A); net = Net(); c = None; good = 0
    try:
        far.alone(); far.stop(); far.carrier(); c = Near(net, far, A.kind, A.bin); far.talker(); off = clocks(c, far); print("clock", off, flush=True); c.ready(far)
        for n in range(A.count):
            kind = A.kinds.split(",")[n % len(A.kinds.split(","))]; far.alone(); c.ros("disconnect", "far")
            if kind == "carrier":
                far.stop(); c.on("pkill -f wan.py; sleep 0.3; true", root=True, check=False); far.run(f"rm -f {far.w}/trace.log"); far.carrier(); c.wan(); far.talker()
            elif kind == "fresh":
                far.run("pkill -u $(id -u) -f '^python3 node.py --ros-args -r __node:=robot_talker'; sleep 0.5; true"); far.talker(); c.on("pkill lablinkd; sleep 0.5; true"); c.daemon(); time.sleep(1)
            c.on(": > /tmp/trace.log", root=True, check=False); far.run(f": > {far.w}/trace.log"); up = c.ready(far); t = time.time()
            v = c.ros("connect", "far", "--overlay", A.overlay, "--topic", "/chatter", *A.allow); e = v["environment"] or {}; foreign = e.get("domain") not in (None, R.DOMAIN)
            if foreign:  # a system that started a moment ago: leave it at once
                c.ros("disconnect", "far"); raise SystemExit("another ROS system started on the far machine, stopping")
            ok = v["_rc"] in (0, 10) and bool(e) and not e.get("relay"); good += ok
            row = dict(n=n + 1, kind=kind, ok=ok, state=v["state"], seconds=v["_s"], ssh_ready=up, start=t, summary=v["summary"][:300], delivery=[x["summary"] for x in v.get("checks", []) if x["id"] in ("delivery", "discovery")], causes=[(x["code"], x["summary"], x.get("evidence")) for x in v["causes"] if x["blocking"]], attempts=v["attempts"], clock=off)
            time.sleep(5); base = A.out / f"{n + 1:02}-{kind}"  # the carriers write their traces every 5 s
            for name, text in (("near", c.on("cat /tmp/trace.log", root=True, check=False).stdout), ("far", far_trace(far))):
                with gzip.open(f"{base}-{name}.gz", "wt") as f:
                    f.write(text)
            with open(A.out / "connects.jsonl", "a") as f:
                f.write(json.dumps(row) + "\n")
            print(f"{'ok  ' if ok else 'FAIL'} {n + 1} {kind} {v['state']} {v['_s']} s {row['delivery']} {'' if ok else row['causes']}", flush=True)
            if not ok and A.stop:
                break
        print(f"{good} of {A.count} direct connects")
    finally:
        c and c.close(); far.stop(); net.close(); clean()
    return good == A.count


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out", type=Path)
    for f in ("target", "host", "user", "pin", "far-ip", "near-ip", "workspace", "sock", "key", "clip", "overlay"):
        p.add_argument("--" + f, required=f != "clip")
    p.add_argument("--kind", default="humble"); p.add_argument("--count", type=int, default=30); p.add_argument("--kinds", default="carrier,fresh,again"); p.add_argument("--stop", action="store_true"); p.add_argument("--allow", action="append", default=[]); A = p.parse_args(); A.allow = [y for x in A.allow for y in ("--allow", x)]; R.A = A
    clean(); budget(14, 14); sys.exit(not main())
