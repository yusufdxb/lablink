#!/usr/bin/env python3
"""Direct DDS between this computer and one real machine on the same
userspace tailnet, with recorded sensor data. The two have no route to each
other, so wan.py carries their UDP datagrams one for one (read it first).

  realdds.py BIN OUT.json --target INSTALLED_LABLINK_NAME --host TAILNET_IP --user USER --pin SHA256:... \\
      --far-ip ADDRESS --near-ip IDLE_ADDRESS --workspace DIR --sock TAILSCALED_SOCK --key SSH_KEY [part ...]

Parts: plain (ROS alone, no LabLink), lablink (the same through `lablink ros
connect`), relay, cut. The far side holds: the campaign's Jazzy build in
WORKSPACE/install, wan.py, node.py, the clip. One ROS domain nobody uses, no
multicast, everything niced, nothing installed. The clip has no commands.
Never leave this running unattended on a shared machine: it refuses to start
when another ROS system runs there, but one may be started a moment later.
"""
import argparse
import collections
import re
import secrets
import sys

HERE = __import__("pathlib").Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ros-campaign"))
import recorded  # noqa: E402
from camp import *  # noqa: E402

HERE = HERE.parent / "ros-harness"  # camp.py has its own

DOMAIN, PORT = 93, 47123
ROWS = []


class Far:
    def __init__(self, a):
        self.a, self.short, self.w, self.token = a, "far", a.workspace, secrets.token_hex(8)

    def run(self, cmd, timeout=90, check=True):
        r = subprocess.run(["/usr/bin/lablink", "exec", "--timeout", str(timeout), self.a.target, cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if check and r.returncode:
            raise RuntimeError(f"far rc {r.returncode}: {r.stdout[-400:]}{r.stderr[-400:]}")
        return r.stdout

    def env(self, rmw=CYC):
        return (f"export PYTHONDONTWRITEBYTECODE=1 ROS_LOG_DIR={self.w}/log ROS_DOMAIN_ID={DOMAIN} RMW_IMPLEMENTATION={rmw} ROS_AUTOMATIC_DISCOVERY_RANGE=SYSTEM_DEFAULT "
                f"CYCLONEDDS_URI=file://{self.w}/cyclone.xml; . /opt/ros/jazzy/setup.bash; . {self.w}/install/setup.bash")

    def alone(self):
        """LabLink follows whatever ROS system runs on a machine. If another
        one is there, connecting would join it: nothing is started then."""
        # As LabLink tells a node from a program that inherited an environment:
        # ROS arguments, or a DDS discovery port (7400 + 250 * domain).
        o = self.run(f"M={7400 + 250 * DOMAIN}; " + "ps -eo args= | grep -E '[-]-ros-args|[d]vrk_system|[r]os2 (run|launch)'; ss -Hlunp | awk -v m=$M '{n=split($4,a,\":\"); p=a[n]; if (p>=7400 && (p-7400)%250==0 && p!=m && /users:/ && $4 ~ /^(0.0.0.0|\\*|239|\\[::\\])/) print}'; true")
        other = [l for l in o.splitlines() if self.w not in l and not re.search(r"python3 (wan|node|echo|talk)\.py|node\.py|grep -E|^python3 -c # LabLink ROS |[-][-]disable-external-lib-logs", l)]
        if other:
            raise SystemExit(f"another ROS system runs on the far machine, stopping: {other[:3]}")

    def stop(self):
        self.run(f"for p in 'python3 wan.py far' 'python3 node.py --ros-args -r __node:=robot_talker' '{self.w}/install/lib/llcamp/player' '{self.w}/install/lib/llcamp/consumer'; do pkill -u $(id -u) -f \"^$p\"; done; sleep 0.5; true")

    def carrier(self):
        self.run(f"cd {self.w} && (WAN_TRACE={self.w}/trace.log setsid nice -n 5 python3 wan.py far {PORT} {self.token} {self.a.near_ip} {self.a.far_ip} {DOMAIN} > wan.log 2>&1 < /dev/null &) ; sleep 1; pgrep -u $(id -u) -f '^python3 wan.py far'")

    def talker(self):
        self.run(f"cd {self.w} || exit 1; ({self.env()}; exec setsid nice -n 5 python3 node.py --ros-args -r __node:=robot_talker) > node.log 2>&1 < /dev/null & sleep 2")

    def play(self, args=""):
        self.run(f"cd {self.w} || exit 1; rm -f pub.log; ({self.env()}; exec setsid nice -n 5 {self.w}/install/lib/llcamp/player {self.w}/data.clip --split /tf --keep {self.w}/pub.log {args} --ros-args -r __node:=go2_replay) > player.log 2>&1 < /dev/null & sleep 4")

    def end_play(self):
        self.run(f"pkill -u $(id -u) -f '^{self.w}/install/lib/llcamp/player'; sleep 0.5; true")


class Near(Client):
    """This computer, as LabLink sees it: a client container whose interface
    wan0 leads to the far machine. SSH goes through forward.py."""

    def __init__(self, net, far, kind, bins):
        a = far.a; self.far = far; self.fwd = f"{PRE}-forward"
        sh("docker", "rm", "-f", self.fwd, check=False)
        sh("docker", "run", "-d", "--rm", "--init", "--name", self.fwd, "--network", net.name, "--ip", f"{net.prefix}.0.3", "-v", "/usr/bin/tailscale:/usr/bin/tailscale:ro", "-v", f"{a.sock}:/ts.sock",
           "-v", f"{HERE}:/h:ro", "--entrypoint", "python3", "lablink-ros-harness:jazzy", "/h/forward.py", "/ts.sock", a.host, "22")
        super().__init__(net, 1, kind, [], bins, cpus=4, mem="2g", extra=["--device", "/dev/net/tun", "-v", f"{a.sock}:/ts.sock", "-v", f"{HERE}:/h:ro", "-v", f"{a.key}:/key:ro"])
        self.envs = ["PATH=/shim:/usr/local/bin:/usr/bin:/bin" if e.startswith("PATH=") else e for e in self.envs]
        cfg = f'sites:\n  - id: lab\n    name: Lab\n    networks: [{{name: wan, cidr: {a.far_ip}/32, active_scan: false}}]\n    devices:\n      - {{name: far, usernames: [{a.user}], expected_ips: ["{a.far_ip}"], host_key_fingerprints: ["{a.pin}"]}}\n'
        self.on("pkill lablinkd; ln -sf /key ~/.ssh/id_ed25519; rm ~/.ssh/id_ed25519.pub; sleep 0.5; true"); (self.dir / "config.yaml").write_text(cfg); os.chmod(self.dir / "config.yaml", 0o600)
        self.wan(); self.on(f"iptables -t nat -A OUTPUT -d {a.far_ip} -p tcp --dport 22 -j DNAT --to {net.prefix}.0.3:22; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE", root=True); self.daemon()
        time.sleep(1.5); self.ll("site", "use", "lab")  # its network is not one this container is on

    def wan(self):
        a = self.far.a; self.on(f"exec env WAN_TRACE=/tmp/trace.log python3 /h/wan.py near /ts.sock {a.host} {PORT} {self.far.token} {a.near_ip} {a.far_ip} {DOMAIN} >/tmp/wan.log 2>&1", root=True, detach=True)
        for _ in range(50):
            if "wan0" in self.on("ip -br l").stdout:
                return
            time.sleep(0.1)
        raise RuntimeError(self.on("cat /tmp/wan.log").stdout)

    def xml(self):
        self.on(f"cat > /tmp/c.xml <<'X'\n<CycloneDDS><Domain Id=\"any\"><General><Interfaces><NetworkInterface name=\"wan0\"/></Interfaces><AllowMulticast>false</AllowMulticast></General><Discovery><ParticipantIndex>auto</ParticipantIndex>"
                f"<MaxAutoParticipantIndex>9</MaxAutoParticipantIndex><Peers><Peer address=\"{self.far.a.far_ip}\"/></Peers></Discovery></Domain></CycloneDDS>\nX")

    def plain(self, cmd, timeout=120, **k):
        return self.on(f"export ROS_DOMAIN_ID={DOMAIN} RMW_IMPLEMENTATION={CYC} CYCLONEDDS_URI=file:///tmp/c.xml; . /opt/ros/{self.kind}/setup.bash; . /ws/install/setup.bash; {cmd}", check=False, timeout=timeout, **k)

    def close(self):
        sh("docker", "rm", "-f", self.fwd, check=False); super().close()


def ok(part, what, cond, detail=""):
    ROWS.append(dict(part=part, check=what, ok=bool(cond), t=round(time.time(), 1), detail=str(detail)[:2500])); Path(A.out).write_text(json.dumps(ROWS, indent=1))
    print(f"{'ok  ' if cond else 'FAIL'} [{part}] {what}{'' if cond else ': ' + str(detail)[:900]}", flush=True); return bool(cond)


def note(part, what, **v):
    ROWS.append(dict(part=part, measure=what, t=round(time.time(), 1), **v)); Path(A.out).write_text(json.dumps(ROWS, indent=1)); print("     ", what, json.dumps(v)[:900], flush=True)


def clocks(c, far):
    """(far clock minus ours, round trip), seconds: the quickest of 40 echoes over the UDP path itself."""
    far.run(f"cd {far.w} && cat > echo.py <<'X'\nimport socket,struct,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',{7400 + 250 * DOMAIN + 240})); s.settimeout(25)\ntry:\n  while True:\n    d,a=s.recvfrom(99); s.sendto(d+struct.pack('<d',time.time()),a)\nexcept TimeoutError: pass\nX\n(setsid python3 echo.py >/dev/null 2>&1 < /dev/null &); sleep 0.5")
    o = c.on(f"python3 - <<'X'\nimport socket,struct,time,json\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); r=[]\nfor _ in range(40):\n  a=time.time(); s.sendto(struct.pack('<d',a),('{far.a.far_ip}',{7400 + 250 * DOMAIN + 240}))\n  try: d,_=s.recvfrom(99)\n  except socket.timeout: continue\n  b=time.time(); r.append((b-a,struct.unpack('<d',d[8:])[0]-(a+b)/2)); time.sleep(.05)\nr.sort(); print(json.dumps([r[0][1],r[0][0],r[len(r)//2][0],len(r)]))\nX").stdout
    return json.loads(o)


def measure(c, far, part, what, run, topics, seconds, offset):
    """Recorded data from there to here: complete, unchanged, how old."""
    at = time.time() + 12; spec = " ".join(f"{t}={x['type']}{'' if x['reliable'] else ':be'}" for t, x in topics.items()); w0 = c.bytes(); u0 = c.cpu()
    out = run(f"{at:.3f} {seconds} {spec}").splitlines(); end = [l for l in out if l.startswith('{"start"')]
    if not end:
        return ok(part, f"{what}: receives", False, out[-5:])
    end = json.loads(end[0]); got, pub = collections.defaultdict(list), collections.defaultdict(list)
    for l in out:
        if l.startswith("M "):
            _, t, n, h, ns = l.split()[:5]; got[t].append((int(n), h, int(ns)))
    time.sleep(1.5)
    for l in far.run(f"gzip -c {far.w}/pub.log | base64 -w0", timeout=120).split()[:1]:
        import base64, gzip
        for y in gzip.decompress(base64.b64decode(l)).decode().splitlines():
            f = y.split()
            if len(f) == 5:
                pub[f[0]].append((int(f[3]) - int(offset * 1e9), int(f[1]), int(f[4])))
    import gzip
    raw = Path(A.out).with_suffix(""); raw = raw.with_name(f"{raw.name}-raw-{len(ROWS)}.json.gz")  # everything the numbers rest on
    with gzip.open(raw, "wt") as f:
        json.dump(dict(what=[part, what], window=[end["start"], end["end"]], offset=offset, received=got, published=pub), f)
    res = {}
    for t, x in topics.items():
        raw = [b for _, b in x["rows"]]; res[t] = recorded.compare(raw, got[t], pub[t], end["start"], end["end"])
        res[t]["missing_at"] = res[t].pop("missing_all")[:20]
        res[t]["recorded_hz"] = round(len(raw) / LENGTH, 1)
    bad = {t: r for t, r in res.items() if r["not_recorded"] or r["twice"] or r["out_of_order"]}; low = {t: r["missing"] for t, r in res.items() if r["missing"]} if part.startswith("relay") else {t: r["share"] for t, r in res.items() if r["share"] < 0.95}  # best effort loses with the line; what the relay loses it must say
    note(part, what, topics=res, late=end["late"], near_cores=round((c.cpu() - u0) / 1e6 / (time.time() - at + 12), 2)); ok(part, f"{what}: nothing changed, doubled or out of order ({sum(r['arrived'] for r in res.values())} messages)", not bad and not end["late"], bad); return low


def main():
    global LENGTH
    far = Far(A); net = Net(); c = None; LENGTH, topics = recorded.load(A.clip); state = {t: topics[t] for t in STATE if t in topics}
    try:
        far.alone(); far.stop(); far.carrier(); c = Near(net, far, A.kind, A.bin); c.xml(); off, rtt, med, n = clocks(c, far); note("path", "UDP between the two machines", far_clock_ahead_s=round(off, 4), rtt_min_ms=round(rtt * 1e3, 1), rtt_median_ms=round(med * 1e3, 1), echoes=f"{n}/40")
        if "plain" in A.parts:
            P = f"plain {A.kind}"; far.talker(); g = c.plain("timeout 25 ros2 topic echo --no-daemon /chatter std_msgs/msg/String | grep -m 20 -c 'data: hi'").stdout.strip(); ok(P, "far to here: 20 messages", g == "20", g)
            tag = secrets.token_hex(4); c.plain(f"timeout 30 ros2 topic pub -w 1 -t 20 -r 10 /from_ws std_msgs/msg/String '{{data: {tag}}}'"); time.sleep(1); g = far.run(f"grep -c {tag} {far.w}/node.log; true").strip(); ok(P, "here to far: 20 of 20 messages, once each", g == "20", g)
            nodes = c.plain("timeout 20 ros2 node list --no-daemon --spin-time 6").stdout; note(P, "nodes seen from here", nodes=nodes.split()); far.stop(); far.carrier(); c.on("pkill -f wan.py; sleep 0.3", root=True, check=False); c.wan()
            for what, sel in (("state topics", state), ("everything recorded", topics)):
                far.play("--only " + ",".join(sel)); low = measure(c, far, P, what, lambda s: c.plain(f"LLCAMP_TRACE=1 /ws/install/lib/llcamp/consumer {s}", timeout=A.seconds + 90).stdout, sel, A.seconds, off); far.end_play(); ok(P, f"{what}: 95 % of each topic", low == {}, low)
        for part in [p for p in ("lablink", "relay") if p in A.parts]:
            far.stop(); far.carrier(); c.on("pkill -f wan.py; sleep 0.3", root=True, check=False); c.wan(); far.talker(); P = f"{part} {A.kind}"; ok(P, "SSH session", c.ready(far) is not None, c.ll("status", "far", "--json").stdout[-600:])
            args = ["--overlay", A.overlay, "--topic", "/chatter", "--send", "/from_ws"] + (["--allow", "relay", "--for", "2h", "--via", "relay"] if part == "relay" else [])
            took = []
            for _ in range(A.connects):
                c.ros("disconnect", "far"); far.alone(); v = c.ros("connect", "far", *args, *A.allow); took.append((v["state"], v["_s"]))
                if v["_rc"] not in (0, 10):
                    break
            e = v["environment"] or {}; note(P, "connect", runs=took, summary=v["summary"], environment=e, causes=[(x["code"], x["summary"][:160]) for x in v["causes"]], attempts=[(x["result"], str(x["detail"])[:300]) for x in v["attempts"]])
            if not ok(P, f"connected {len(took)} times in a row, {'by relay' if part == 'relay' else 'directly, without the relay'}", v["_rc"] in (0, 10) and len(took) == A.connects and bool(e.get("relay")) == (part == "relay"), (v["state"], v["summary"])):
                continue
            g = c.ll("ros", "exec", "far", "--", "bash", "-c", "timeout 30 ros2 topic echo --no-daemon /chatter std_msgs/msg/String | grep -m 20 -c 'data: hi'").stdout.strip(); ok(P, "far to here: 20 messages", g == "20", g)
            tag = secrets.token_hex(4); c.ll("ros", "exec", "far", "--", "timeout", "30", "ros2", "topic", "pub", "-w", "1", "-t", "20", "-r", "10", "/from_ws", "std_msgs/msg/String", "{data: " + tag + "}"); time.sleep(1)
            g = far.run(f"grep -c {tag} {far.w}/node.log; true").strip(); ok(P, "here to far: 20 of 20 messages, once each", g == "20", g); exe = str(Path(A.overlay).parent / "lib/llcamp/consumer")
            for what, sel in (("state topics", state), ("everything recorded", topics)):
                far.play("--only " + ",".join(sel)); time.sleep(3); low = measure(c, far, P, what, lambda s: c.ll("ros", "exec", "far", "--", "env", "LLCAMP_TRACE=1", exe, *s.split(), timeout=A.seconds + 90).stdout, sel, A.seconds, off); far.end_play()
                st = (c.ros("status", "far").get("connections") or [{}])[0]; ok(P, f"{what}: " + ("each missing message is reported" if part == "relay" else "95 % of each topic"), low == {} or part == "relay" and sum(low.values()) <= (st.get("relay") or {}).get("dropped", 0) + (st.get("relay") or {}).get("unknown", 0), (low, st.get("relay")))
            if "cut" in A.parts:
                c.ll("ros", "policy", "far", "--interval", "60"); t = time.time()
                if part == "relay":
                    sh("docker", "pause", c.fwd); time.sleep(20); sh("docker", "unpause", c.fwd)
                else:
                    c.on("ip link set wan0 down", root=True); time.sleep(20); c.on(f"ip link set wan0 up; ip route replace {A.far_ip}/32 dev wan0 src {A.near_ip}", root=True)
                t1 = time.time(); g = "0"
                while time.time() < t1 + 120 and g != "10":
                    g = c.ll("ros", "exec", "far", "--", "bash", "-c", "timeout 12 ros2 topic echo --no-daemon /chatter std_msgs/msg/String | grep -m 10 -c 'data: hi'").stdout.strip()
                ok(P, "path gone for 20 s: data flows again without a command", g == "10", g); note(P, "after a 20 s cut", flows_again_after_s=round(time.time() - t1, 1), state=(c.ros("status", "far").get("connections") or [{}])[0].get("state"))
            c.ros("disconnect", "far")
        note("path", "carrier", near=c.on("tail -n 1 /tmp/wan.log").stdout, far=far.run(f"tail -n 1 {far.w}/wan.log")); off2 = clocks(c, far)[0]; note("path", "clocks at the end", drift_ms=round((off2 - off) * 1e3, 2))
    finally:
        c and c.close(); far.stop(); net.close(); clean()


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("bin"); p.add_argument("out"); p.add_argument("parts", nargs="*")
    for f in ("target", "host", "user", "pin", "far-ip", "near-ip", "workspace", "sock", "key", "clip", "overlay"):
        p.add_argument("--" + f, required=True)
    p.add_argument("--kind", default="humble"); p.add_argument("--seconds", type=int, default=30); p.add_argument("--connects", type=int, default=3); p.add_argument("--allow", action="append", default=[]); A = p.parse_intermixed_args()
    A.allow = [y for x in A.allow for y in ("--allow", x)]; A.parts = A.parts or ["plain", "lablink", "relay", "cut"]
    clean(); budget(14, 14); main(); bad = [x for x in ROWS if x.get("ok") is False]; print(f"{sum(1 for x in ROWS if x.get('ok'))} passed, {len(bad)} failed"); sys.exit(bool(bad))
