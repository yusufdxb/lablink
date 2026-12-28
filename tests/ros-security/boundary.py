#!/usr/bin/env python3
"""Who reaches a ROS domain that is meant for one computer and one user?

  boundary.py [--distro D] [--rmw R] [--mode M] [--out FILE]

Plain containers, no LabLink: this compares the settings LabLink could give
its local environment. In each cell a subscriber ("the relay's local end")
counts messages from: `user`, the same account with the same environment
(must arrive); `lan`, another computer on the network that tries both DDS
vendors, unicast to every discovery port and multicast; `local`, another
account on the same computer, which knows everything but the key files.
Sockets are listed as the kernel has them.
`keys` is what LabLink uses: nothing of the others may arrive. The other modes
are the comparison; there the user's own messages must arrive, or the cell
proves nothing."""
import argparse, itertools, json, subprocess, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor

SUB = r'''
import json,sys,time,rclpy
from rclpy.qos import QoSProfile
from std_msgs.msg import String
rclpy.init(); n=rclpy.create_node("victim"); c={}
def cb(m): c[m.data.split()[0]]=c.get(m.data.split()[0],0)+1
n.create_subscription(String,"/cmd",cb,QoSProfile(depth=1000)); t=time.time()
while time.time()-t<float(sys.argv[1]):
    rclpy.spin_once(n,timeout_sec=0.1); open("/tmp/count","w").write(json.dumps(c))
'''
PUB = r'''
import sys,time,rclpy
from std_msgs.msg import String
rclpy.init(); n=rclpy.create_node("p"+sys.argv[1]); p=n.create_publisher(String,"/cmd",1000); t=time.time()
while time.time()-t<float(sys.argv[2]):
    if time.time()-t>1.5: p.publish(String(data=sys.argv[1]+" x"))
    rclpy.spin_once(n,timeout_sec=0.05)
print("matched",p.get_subscription_count(),flush=True)
'''
DOM = 77
PORTS = [7400 + 250 * DOM + 10 + 2 * i for i in range(40)]
LO_CYC = '<CycloneDDS><Domain id="any"><General><Interfaces><NetworkInterface address="127.0.0.1" multicast="false"/></Interfaces><AllowMulticast>false</AllowMulticast></General><Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>60</MaxAutoParticipantIndex><Peers><Peer address="127.0.0.1"/></Peers></Discovery></Domain></CycloneDDS>'


def fast(ip, peers, white=None):
    w = f"<interfaceWhiteList><address>{white}</address></interfaceWhiteList>" if white else ""
    meta = f"<metatrafficUnicastLocatorList><locator><udpv4><address>{white}</address></udpv4></locator></metatrafficUnicastLocatorList>" if white else ""
    loc = "".join(f"<locator><udpv4><port>{p}</port><address>{ip}</address></udpv4></locator>" for p in peers)
    return ('<?xml version="1.0" encoding="UTF-8"?><profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles"><transport_descriptors><transport_descriptor><transport_id>u</transport_id><type>UDPv4</type>' + w +
            '<maxInitialPeersRange>60</maxInitialPeersRange></transport_descriptor></transport_descriptors><participant profile_name="x" is_default_profile="true"><rtps><userTransports><transport_id>u</transport_id></userTransports><useBuiltinTransports>false</useBuiltinTransports><builtin>' + meta + f"<initialPeersList>{loc}</initialPeersList></builtin></rtps></participant></profiles>")


def sh(*a, **k): return subprocess.run(a, capture_output=True, text=True, timeout=k.pop("timeout", 90), **k)


def env(mode, distro, rmw, uid):
    e = {"ROS_DOMAIN_ID": DOM, "RMW_IMPLEMENTATION": rmw, "HOME": "/tmp", "ROS_LOG_DIR": f"/tmp/log{uid}"}
    if distro == "humble": e["ROS_LOCALHOST_ONLY"] = 1
    else: e["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "LOCALHOST"
    if mode != "range":
        if "cyclone" in rmw:
            e["CYCLONEDDS_URI"] = LO_CYC
            if distro == "humble": e["ROS_LOCALHOST_ONLY"] = 0  # it adds a second interface entry, which Cyclone refuses
        else:
            e["FASTRTPS_DEFAULT_PROFILES_FILE"] = e["FASTDDS_DEFAULT_PROFILES_FILE"] = "/tmp/lo.xml"
            if distro == "humble": e["ROS_LOCALHOST_ONLY"] = 0
            else: e["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "SYSTEM_DEFAULT"
    if mode == "keys" and uid == 1000:
        e.update(ROS_SECURITY_KEYSTORE="/tmp/ks", ROS_SECURITY_ENABLE="true", ROS_SECURITY_STRATEGY="Enforce", ROS_SECURITY_ENCLAVE_OVERRIDE="/lablink")
    return e


def cell(distro, rmw, mode):
    i = uuid.uuid4().hex[:6]; img = f"lablink-ros-env:{distro}"; net, v, a = f"bnd-{i}", f"bnd-v-{i}", f"bnd-a-{i}"; r = dict(distro=distro, rmw=rmw, mode=mode)
    def ex(c, uid, e, script, *args, bg=False, t=60):
        o = [x for k, val in e.items() for x in ("-e", f"{k}={val}")]
        return sh("docker", "exec", *(["-d"] if bg else []), "-u", str(uid), *o, c, "bash", "-c", '. /opt/ros/*/setup.bash; exec "$@"', "_", *script, *map(str, args), timeout=t)
    try:
        sh("docker", "network", "create", net)
        for c in (v, a): sh("docker", "run", "-d", "--rm", "--name", c, "--network", net, "--ipc", "private", "--entrypoint", "sleep", img, "400")
        ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", v).stdout.strip()
        lo = fast("127.0.0.1", PORTS, "127.0.0.1")
        subprocess.run(["docker", "exec", "-i", v, "sh", "-c", "cat > /tmp/lo.xml; chmod 644 /tmp/lo.xml"], input=lo, text=True)
        subprocess.run(["docker", "exec", "-i", a, "sh", "-c", "cat > /tmp/at.xml; chmod 644 /tmp/at.xml"], input=fast(ip, PORTS + [7400 + 250 * DOM]), text=True)
        if mode == "keys":
            k = ex(v, 1000, {"HOME": "/tmp", "ROS_DOMAIN_ID": DOM}, ["bash", "-c", "umask 077; ros2 security create_keystore /tmp/ks && ros2 security create_enclave /tmp/ks /lablink; ls -ld /tmp/ks"]); r["keystore"] = (k.stdout + k.stderr)[-200:]
        e = env(mode, distro, rmw, 1000)
        ex(v, 1000, e, ["python3", "-c", SUB], 45, bg=True); time.sleep(3)
        r["sockets"] = sorted({x.split()[1].replace(":", " ") for x in sh("docker", "exec", v, "cat", "/proc/net/udp").stdout.splitlines()[1:]})
        r["exposed"] = [s for s in r["sockets"] if not s.split()[0].endswith("7F") and int(s.split()[1], 16) != 0]
        r["exposed"] = [f"{'.'.join(str(b) for b in bytes.fromhex(s.split()[0])[::-1])}:{int(s.split()[1],16)}" for s in r["exposed"]]
        r["user_out"] = (lambda x: (x.stdout + x.stderr)[-160:])(ex(v, 1000, e, ["python3", "-c", PUB], "user", 5))
        g = ex(v, 1000, e, ["timeout", "8", "ros2", "topic", "list", "--no-daemon", "--spin-time", "3"]); r["cli_sees_topic"] = "/cmd" in g.stdout
        cyc = f'<CycloneDDS><Domain id="any"><General><AllowMulticast>true</AllowMulticast></General><Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>60</MaxAutoParticipantIndex><Peers><Peer address="{ip}"/></Peers></Discovery></Domain></CycloneDDS>'
        for w, x in (("rmw_cyclonedds_cpp", {"CYCLONEDDS_URI": cyc}), ("rmw_fastrtps_cpp", {"FASTRTPS_DEFAULT_PROFILES_FILE": "/tmp/at.xml", "FASTDDS_DEFAULT_PROFILES_FILE": "/tmp/at.xml"})):
            z = ex(a, 1000, {"ROS_DOMAIN_ID": DOM, "RMW_IMPLEMENTATION": w, "HOME": "/tmp", **x}, ["python3", "-c", PUB], "lan", 6); r["lan_" + w[4:8]] = z.stdout.strip()[-40:]
        z = ex(v, 1234, env(mode, distro, rmw, 1234), ["python3", "-c", PUB], "local", 6); r["local_out"] = (z.stdout + z.stderr)[-120:]
        c = json.loads(sh("docker", "exec", v, "cat", "/tmp/count").stdout or "{}"); r["arrived"] = {k: c.get(k, 0) for k in ("user", "lan", "local")}
    except Exception as e:
        r["error"] = repr(e)[:300]
    finally:
        sh("docker", "rm", "-f", v, a); sh("docker", "network", "rm", net)
    r.pop("sockets", None); print(json.dumps(r), flush=True); return r


def judge(r):
    a = r.get("arrived") or {}
    if r.get("error") or not a.get("user"): return False
    # Fast DDS is what the relay uses on Linux: no socket of it may be reachable.
    # Cyclone (macOS) always listens on every interface; there the keys alone
    # keep others out, and "exposed" says so.
    return r["mode"] != "keys" or (a["lan"] == 0 and a["local"] == 0 and (r["exposed"] == [] or "cyclone" in r["rmw"]))


if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("--distro", nargs="*", default=["humble", "jazzy", "lyrical"]); p.add_argument("--rmw", nargs="*", default=["rmw_cyclonedds_cpp", "rmw_fastrtps_cpp"]); p.add_argument("--mode", nargs="*", default=["range", "loopback", "keys"]); p.add_argument("--out"); A = p.parse_args()
    with ThreadPoolExecutor(4) as ex: rows = list(ex.map(lambda c: cell(*c), itertools.product(A.distro, A.rmw, A.mode)))
    for r in rows: r["ok"] = judge(r)
    # The attacks have to work where nothing stops them.
    if "range" in A.mode and not any((r.get("arrived") or {}).get("local") for r in rows if r["mode"] == "range"): rows.append(dict(mode="control", ok=False, error="the attacker reached nobody in any mode: the test shows nothing"))
    if A.out: open(A.out, "a").writelines(json.dumps(dict(x, t=time.time())) + "\n" for x in rows)
    sys.exit(not all(r["ok"] for r in rows))
