import sys, time, json
from camp import *
clean(); budget(12, 12); net = Net(); r = Robot(net); r.play()
print("player", r.on("tail -1 /tmp/player.log").stdout[:300])
b = sys.argv[1]
cs = parallel(lambda x: Client(net, x[0], x[1], [r], b), list(enumerate(["humble", "jazzy", "lyrical", "none"], 1)))
print("ready", parallel(lambda c: c.ready(r), cs))
for c in cs:
    v = c.connect(r, "--allow", "download") if c.kind != "humble" else c.connect(r)
    e = v["environment"] or {}
    print(c.kind, v["state"], v["_s"], "s", e.get("distro"), (e.get("runtime") or {}).get("kind"), e.get("rmw"), "mc" if e.get("multicast") else "uc", "|", v["summary"][-260:])
    if v["_rc"] not in (0, 10): print(json.dumps(v["attempts"])[:900], [x["summary"] for x in v["causes"] if x["blocking"]])
T = STATE + ["/utlidar/cloud", "/scan", "/camera/image_raw"]
for c in cs:
    g = c.consume(r, T, 8); print(c.kind, judge(r, g, T) if "error" not in g else g, {k: (v["p50"], v["p95"]) for k, v in g.get("topics", {}).items()})
