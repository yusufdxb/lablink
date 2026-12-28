#!/usr/bin/env python3
"""Networks that misbehave, clients that come and go, and several robots.

  scenarios.py BIN OUT.json [part ...]      parts: networks roaming independence robots slowclient messages
"""
import json
import sys

from camp import *

ROWS, OUT, BIN = [], None, None
LIDAR = STATE + ["/utlidar/cloud"]
ok_state = lambda v: v["_rc"] in (0, 10)


def ok(part, what, cond, detail=""):
    ROWS.append(dict(part=part, check=what, ok=bool(cond), detail=str(detail)[:1500])); OUT.write_text(json.dumps(ROWS, indent=1))
    print(f"{'ok  ' if cond else 'FAIL'} [{part}] {what}{'' if cond else ': ' + str(detail)[:700]}", flush=True)


def note(part, what, **v):
    ROWS.append(dict(part=part, measure=what, **v)); OUT.write_text(json.dumps(ROWS, indent=1)); print("     ", what, json.dumps(v)[:500], flush=True)


def got(c, r, topics=LIDAR, s=8):
    quiet()
    g = c.consume(r, topics, s)
    return judge(r, g, topics), g


def status(c, r):
    v = c.ros("status", r.short); return v["_rc"], (v.get("connections") or [{}])[0]


def wait(f, limit, every=0.5):
    t = time.time()
    while time.time() - t < limit:
        if f():
            return round(time.time() - t, 1)
        time.sleep(every)
    return None


def networks():
    """Simulated links (netem on the robot and the client): native and relay."""
    P = {"lan": None, "wifi-good": "delay 2ms 1ms loss 0.1% rate 200mbit", "wifi-busy": "delay 8ms 5ms loss 1% rate 60mbit",
         "wifi-poor": "delay 25ms 15ms loss 4% rate 25mbit", "wan": "delay 40ms 5ms loss 0.2% rate 100mbit"}

    def one(x):
        i, (name, spec), relay = x
        net = Net(f"{PRE}-n{i}", f"10.{100 + 10 * ID + i}"); r = Robot(net, f"n{i}", cpus=2, mem="2g"); r.play()
        if relay:
            r.isolate()
        c = Client(net, 100 + i, "humble", [r], BIN)
        c.ready(r); quiet(); r.link(spec); c.link(spec)
        v = c.connect(r, *(["--allow", "relay", "--for", "1h"] if relay else []))
        s, g = got(c, r, s=12) if ok_state(v) else ({}, {})
        lat = {t: g["topics"][t]["p95"] for t in ("/utlidar/imu", "/utlidar/cloud") if "topics" in g}
        res = (name, relay, v["state"], v["_s"], v["summary"], s, lat); c.close(); r.close(); net.close(); return res
    todo = [(i, p, rel) for i, (p, rel) in enumerate((p, rel) for p in P.items() for rel in (False, True))]
    for name, relay, state, secs, summ, s, lat in parallel(one, todo, 5):
        w = min((x or 0) for x in s.values()) if s else 0
        note("networks", f"{name} {'relay' if relay else 'native'}", state=state, connect_s=secs, share=s, p95_ms=lat)
        ok("networks", f"{name} {'relay' if relay else 'native'}: connects, or says why not", state in ("connected", "limited", "action-required", "failed", "unreachable") and summ, (state, summ))
        if name in ("lan", "wifi-good"):
            ok("networks", f"{name} {'relay' if relay else 'native'}: 95 % of every topic", w >= 0.95, (state, s))
        else:  # how much passes is a measurement; plain CONNECTED promises data
            ok("networks", f"{name} {'relay' if relay else 'native'}: not called connected while a topic loses half", state != "connected" or w >= 0.5, (state, s))


def roaming():
    """What a laptop does: new DHCP address, other interface, out of range."""
    net = Net(); r = Robot(net, cpus=4); r.play()
    rows = {}
    for i, (kind, relay) in enumerate((("humble", False), ("jazzy", False)), 1):
        c = Client(net, i, kind, [r], BIN); c.ready(r); v = c.connect(r); ok("roaming", f"{kind}: connected", v["_rc"] == 0, v["summary"])
        c.ll("ros", "policy", r.short, "--interval", "60")
        new = f"{net.prefix}.3.{20 + i}"; t0 = time.time() * 1000
        c.on(f"ip addr flush dev eth0; ip addr add {new}/22 dev eth0; ip route add default via {net.prefix}.0.1", root=True)
        dt = wait(lambda: (lambda x: x[0] in (0, 10) and (x[1]["environment"]["address"] == new or x[1]["environment"]["multicast"]) and x[1]["checked_ms"] > t0)(status(c, r)), 150)
        s, _ = got(c, r); ok("roaming", f"{kind}: new DHCP address, repaired without a command", dt is not None and min(s.values()) > 0.95, (dt, status(c, r)[1].get("summary"), s)); note("roaming", f"{kind} DHCP change", recovered_s=dt)
        t0 = time.time() * 1000; c.on("ip link set eth0 down", root=True)
        lost = wait(lambda: status(c, r)[0] not in (0, 10), 90); time.sleep(5)
        c.on(f"ip link set eth0 up; ip route add default via {net.prefix}.0.1", root=True); t1 = time.time() * 1000
        dt = wait(lambda: (lambda x: x[0] in (0, 10) and x[1]["checked_ms"] > t1)(status(c, r)), 150)
        s, _ = got(c, r); ok("roaming", f"{kind}: out of range is shown, and it comes back by itself", lost is not None and dt is not None and min(s.values()) > 0.95, (lost, dt, s)); note("roaming", f"{kind} link down", shown_s=lost, recovered_s=dt)
        # Another interface: a dock instead of Wi-Fi.
        c.on("ip link set eth0 down; ip link set eth0 name wlan7; ip link add dock0 type dummy; true", root=True)
        c.on(f"ip link set wlan7 name dock1; ip addr flush dev dock1; ip addr add {new}/22 dev dock1; ip link set dock1 up; ip route add default via {net.prefix}.0.1", root=True); t1 = time.time() * 1000
        dt = wait(lambda: (lambda x: x[0] in (0, 10) and x[1]["environment"]["interface"] == "dock1" and x[1]["checked_ms"] > t1)(status(c, r)), 200)
        s, _ = got(c, r); ok("roaming", f"{kind}: other interface, repaired without a command", dt is not None and min(s.values()) > 0.95, (dt, status(c, r)[1].get("summary"), s)); note("roaming", f"{kind} interface change", recovered_s=dt)
        c.close()
    r.close(); net.close()


def relays_on(r):
    return int(r.on("pgrep -fc '^python3 -c .*_lablink_relay_'; true").stdout.strip() or 0)


def independence():
    """Eight clients of all kinds on one robot, relay only: what happens to
    one must not touch the others."""
    P = "independence"; net = Net(); r = Robot(net); r.play(); r.isolate()
    pid = r.on("pgrep -x player").stdout.strip()
    kinds = ["humble", "jazzy", "lyrical", "none"] * 2
    cs = parallel(lambda x: Client(net, x[0], x[1], [r], BIN), list(enumerate(kinds, 1))); parallel(lambda c: c.ready(r), cs)
    v = parallel(lambda c: c.connect(r, "--allow", "relay", "--for", "2h"), cs)
    ok(P, "eight mixed clients relay at once", all(x["_rc"] == 10 for x in v), [(x["state"], x["summary"][-200:]) for x in v if x["_rc"] != 10])
    ok(P, "one relay per client on the robot", relays_on(r) == 8, relays_on(r))
    fresh = Client(net, 9, "humble", [r], BIN); fresh.ready(r); x = fresh.connect(r)
    ok(P, "another client has no permission because others do", x["_rc"] == 7 and relays_on(r) == 8, x["state"]); fresh.close()

    def others(gone, during):
        rest = [c for c in cs if c not in gone]
        with cf.ThreadPoolExecutor(1) as ex:
            f = ex.submit(lambda: (time.sleep(9), during())[1])  # inside the window
            res = parallel(lambda c: got(c, r, ["/lowstate", "/utlidar/imu"], 10), rest, 8); f.result()
        return {c.name: (min((a or 0) for a in s.values()), max(t["gap_ms"] for t in g["topics"].values()) if "topics" in g else None) for c, (s, g) in zip(rest, res)}
    fine = lambda d: all(a >= 0.97 and g is not None and g < 1000 for a, g in d.values())
    a, b, c3, d, e = cs[:5]
    q = others([a], lambda: a.ll("ros", "policy", r.short, "--allow", "none"))
    ok(P, "withdrawing one permission leaves the others' data alone", fine(q), q); ok(P, "and ends that relay", wait(lambda: relays_on(r) == 7, 20) is not None and status(a, r)[0] == 7, relays_on(r))
    q = others([a, b], b.close); ok(P, "a client that vanishes leaves the others' data alone", fine(q), q)
    ok(P, "its relay on the robot ends by itself", (dt := wait(lambda: relays_on(r) == 6, 30)) is not None, relays_on(r)); note(P, "vanished client's relay ended", after_s=dt)
    c3.on("pkill -9 lablinkd"); ok(P, "a killed daemon takes its relay along", (dt := wait(lambda: relays_on(r) == 5, 30)) is not None, relays_on(r)); note(P, "killed daemon's relay ended", after_s=dt)
    c3.daemon(); ok(P, "and brings it back when it returns", wait(lambda: status(c3, r)[0] == 10 and relays_on(r) == 6, 60) is not None, status(c3, r)[1].get("summary"))
    d.ll("ros", "policy", r.short, "--allow", "relay", "--for", "5s"); ok(P, "one permission expires alone", wait(lambda: relays_on(r) == 5, 30) is not None and status(d, r)[0] == 7, relays_on(r))
    key = e.on("cut -d' ' -f2 ~/.ssh/id_ed25519.pub").stdout.strip()[-40:]
    r.on(f"grep -v '{key}' ~/.ssh/authorized_keys > ~/.ssh/k; cat ~/.ssh/k > ~/.ssh/authorized_keys; rm ~/.ssh/k")
    ok(P, "its session is dropped", r.drop_ssh(e.ip) > 0)
    live = [c for c in cs if c not in (a, b, d, e)]
    q = others([a, b, d, e], lambda: None); ok(P, "a client whose access was removed does not affect the others", fine(q), q)
    parallel(lambda c: c.ros("disconnect", r.short), [c for c in cs if c is not b]); time.sleep(4)
    ok(P, "after everyone disconnects nothing of LabLink runs on the robot", relays_on(r) == 0, relays_on(r))
    left = environments()
    ok(P, "and no isolated environment is left", not left, left); ok(P, "the robot's nodes ran through all of it", r.on("pgrep -x player").stdout.strip() == pid)
    parallel(lambda c: c.close(), cs); r.close(); net.close(); del live


def robots():
    """Commands for one simulated robot must never reach another."""
    P = "robots"; sink = lambda r: json.loads(r.on("cat /tmp/sink.json").stdout or "{}")

    def send(c, r, tag, n=20):
        x = c.ll("ros", "exec", r.short, "--", "timeout", "40", "ros2", "topic", "pub", "-w", "1", "-r", "10", "-t", str(n), "/sim_cmd", "std_msgs/msg/String", "{data: " + tag + "}")
        time.sleep(1.5); return x
    for mode in ("relay", "relay-robots-share-lan", "native", "native-same-domain"):
        net = Net(); same = mode != "native"
        rs = [Robot(net, n, 10 + i, cpus=2, mem="2g", domain=40 if same else 40 + i) for i, n in enumerate("abc")]
        for r in rs:
            r.ros(f"python3 /camp/sink.py {'from-c' if r.short == 'c' else ''}", "sink")
            if mode == "relay":
                r.isolate()
            elif mode == "relay-robots-share-lan":  # they reach each other, the clients (x.x.1.0/24) reach neither
                r.isolate(f"{net.prefix}.1.0/24")
        cs = parallel(lambda x: Client(net, x[0], x[1], rs, BIN), list(enumerate(("humble", "none"), 1)))
        for c in cs:
            [c.ready(r) for r in rs]
            for r in rs:
                args = ["--allow", "relay", "--for", "1h"] + (["--send", "/sim_cmd"] if r.short != "c" else []) if mode.startswith("relay") else []
                v = c.connect(r, *args)
                if mode == "native-same-domain" and r.short != "a":
                    ok(P, f"{mode}/{c.kind}: robot {r.short} in a domain already used is LIMITED and says so", v["_rc"] == 10 and "reaches the others" in v["summary"], (v["state"], v["summary"]))
                else:
                    ok(P, f"{mode}/{c.kind}: connected to {r.short}", ok_state(v), (v["state"], v["summary"]))
        if mode == "native-same-domain":
            parallel(lambda c: c.close(), cs); [r.close() for r in rs]; net.close(); continue
        time.sleep(3)
        if mode == "relay-robots-share-lan":
            for r in rs[1:]:
                v = cs[0].ros("check", r.short); ok(P, f"{mode}: LabLink says that {r.short} shares a domain with the others", v["_rc"] == 10 and "themselves" in v["summary"] + json.dumps(v["causes"]), (v["state"], v["summary"]))
            send(cs[0], rs[0], "for-a"); note(P, mode, received={r.short: sink(r) for r in rs}); parallel(lambda c: c.close(), cs); [r.close() for r in rs]; net.close(); continue
        for c in cs:
            for r in rs[:2]:
                send(c, r, f"{c.kind}-for-{r.short}")
        got_ = {r.short: sink(r) for r in rs}; note(P, mode, received=got_)
        for c in cs:
            for r in rs[:2]:
                tag = f"{c.kind}-for-{r.short}"; n = got_[r.short].get(tag, 0)
                ok(P, f"{mode}: {tag} arrives at {r.short}", n >= 19, got_)
                ok(P, f"{mode}: {tag} reaches no other robot", all(got_[o.short].get(tag, 0) == 0 for o in rs if o is not r), got_)
        ok(P, f"{mode}: robot c's own commands reach no other robot", all("from-c" not in got_[k] for k in "ab"), got_)
        if mode == "relay":
            x = cs[0].ll("ros", "exec", "c", "--", "bash", "-c", "timeout 14 ros2 topic echo /sim_cmd std_msgs/msg/String > /tmp/heard & sleep 4; timeout 20 ros2 topic pub -w 0 -r 10 -t 30 /sim_cmd std_msgs/msg/String '{data: unnamed}' >/dev/null; wait; grep -c unnamed /tmp/heard")
            heard = int((x.stdout.split() or ["0"])[-1]); ok(P, "relay: a topic without --send never reaches the robot, though it is published here", heard >= 20 and "unnamed" not in sink(rs[2]), (heard, sink(rs[2])))
            doms = [status(cs[0], r)[1]["environment"]["domain"] for r in rs]; ok(P, "relay: a local domain for each robot", len(set(doms)) == 3, doms)
        parallel(lambda c: c.close(), cs); [r.close() for r in rs]; net.close()


def slowclient():
    """One client on a bad link, or frozen: the others must not notice."""
    P = "slowclient"
    for relay in (False, True):
        way = "relay" if relay else "native"; net = Net(); r = Robot(net); r.play()
        if relay:
            r.isolate()
        cs = parallel(lambda x: Client(net, x[0], x[1], [r], BIN), list(enumerate(("humble", "jazzy", "lyrical", "none"), 1)))
        for c in cs:
            c.ready(r); v = c.connect(r, *(["--allow", "relay", "--for", "1h"] if relay else [])); ok(P, f"{way}: {c.kind} connected", ok_state(v), v["summary"])
        for what in ("alone", "slow", "frozen"):
            quiet(); at = time.time() + 8
            if what == "slow":
                r.slow(cs[0])
            with cf.ThreadPoolExecutor(1) as ex:
                if what == "frozen":
                    r.on("tc qdisc del dev eth0 root", root=True)
                    f = ex.submit(lambda: (time.sleep(11), sh("docker", "pause", cs[0].name), time.sleep(6), sh("docker", "unpause", cs[0].name)))
                g = parallel(lambda c: c.consume(r, LIDAR, 12, at), cs)
            s = [judge(r, x, LIDAR) for x in g]; rest = [min((v or 0) for v in x.values()) for x in s[1:]]
            gap = [max(t["gap_ms"] for t in x["topics"].values()) if "topics" in x else None for x in g[1:]]; p95 = [x["topics"]["/utlidar/cloud"]["p95"] if "topics" in x else None for x in g[1:]]
            note(P, f"{way}, client 1 {what}", client1=s[0], others_worst=rest, others_gap_ms=gap, others_lidar_p95_ms=p95)
            if what == "slow" and not relay:
                continue  # a reliable DDS writer waits for its slowest reader: measured, not promised
            ok(P, f"{way}: the others get everything while client 1 is {what}", min(rest) >= 0.97 and max(x or 9e9 for x in gap) < 1000, (rest, gap))
        parallel(lambda c: c.close(), cs); r.close(); net.close()


def messages():
    """The robot's own message packages: absent, present, or different."""
    P = "messages"; net = Net(); r = Robot(net, cpus=3, mem="3g"); r.play()
    cs = parallel(lambda x: Client(net, x[0], x[1], [r], BIN, overlay=False), list(enumerate(("humble", "jazzy", "lyrical", "none"), 1)))
    for c in cs:
        c.ready(r); v = c.connect(r, "--topic", "/lowstate"); codes = {x["code"] for x in v["causes"]}
        ok(P, f"{c.kind}: without the Unitree messages it is LIMITED and names them", v["_rc"] == 10 and "missing-message-type" in codes and "unitree_go" in json.dumps(v["causes"]), (v["state"], codes))
        c.overlay = f"{WORK}/ws-humble/install/setup.bash"; v = c.connect(r, "--topic", "/lowstate")
        ok(P, f"{c.kind}: with them it is connected", v["_rc"] == 0, (v["state"], v["summary"]))
        s, _ = got(c, r); ok(P, f"{c.kind}: and receives LowState", (s["/lowstate"] or 0) > 0.97, s)
    c = cs[0]  # the same package, another version of the definition
    c.on(f"mkdir -p {c.dir}/ws; cp -r {WORK}/ws-humble/install {c.dir}/ws/; sed -i 's/^uint32 tick.*/uint64 tick/' {c.dir}/ws/install/share/unitree_go/msg/LowState.msg")
    c.overlay = f"{c.dir}/ws/install/setup.bash"; v = c.connect(r)
    ok(P, "a different version of a definition is found", any(x["code"] == "type-definition-mismatch" and "LowState" in x["summary"] for x in v["causes"]) and v["_rc"] == 10, (v["state"], [x["summary"] for x in v["causes"]]))
    parallel(lambda c: c.close(), cs); r.close(); net.close()


if __name__ == "__main__":
    BIN, OUT = sys.argv[1], Path(sys.argv[2]); parts = sys.argv[3:] or ["networks", "roaming", "independence", "robots", "slowclient", "messages"]
    clean(); budget(12, 13)
    for p in parts:
        print("==", p, "others use", quiet(), "cores", flush=True)
        try:
            globals()[p]()
        except Exception as e:
            import traceback; traceback.print_exc(); ok(p, "ran", False, repr(e))
        clean()
    bad = [x for x in ROWS if x.get("ok") is False]; print(f"{sum(1 for x in ROWS if x.get('ok'))} passed, {len(bad)} failed"); sys.exit(bool(bad))
