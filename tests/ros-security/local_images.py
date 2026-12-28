#!/usr/bin/env python3
"""The local hop alone: numbered, hashed images from one process to another on
this computer, under each setting LabLink could give its local environment.
  local_images.py [--distro D ...] [--out FILE]"""
import argparse, json, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from boundary import DOM, PORTS, sh

PUB = r'''
import sys,time,rclpy,hashlib,os,struct
from rclpy.qos import *
from std_msgs.msg import UInt8MultiArray
rclpy.init(); n=rclpy.create_node("cam"); be=sys.argv[1]=="be"; size=int(sys.argv[2]); hz=float(sys.argv[3]); N=int(sys.argv[4])
p=n.create_publisher(UInt8MultiArray,"/img",QoSProfile(depth=10,reliability=ReliabilityPolicy.BEST_EFFORT if be else ReliabilityPolicy.RELIABLE)); t=time.time()
while not p.get_subscription_count() and time.time()-t<15: time.sleep(.05)
print("match %.2f"%(time.time()-t),flush=True); time.sleep(1); body=os.urandom(size); m=UInt8MultiArray(); t=time.time()
for i in range(N):
    d=struct.pack("<I",i)+body[4:]; h=hashlib.md5(d).digest(); import array; m.data=array.array("B",d+h); p.publish(m); time.sleep(max(0,t+(i+1)/hz-time.time()))
time.sleep(2)
'''
SUB = r'''
import sys,time,rclpy,hashlib,struct,json
from rclpy.qos import *
from std_msgs.msg import UInt8MultiArray
rclpy.init(); n=rclpy.create_node("view"); be=sys.argv[1]=="be"; got=[]; bad=[0]
def cb(m):
    b=bytes(m.data); got.append(struct.unpack("<I",b[:4])[0]); bad[0]+=hashlib.md5(b[:-16]).digest()!=b[-16:]
n.create_subscription(UInt8MultiArray,"/img",cb,QoSProfile(depth=10,reliability=ReliabilityPolicy.BEST_EFFORT if be else ReliabilityPolicy.RELIABLE)); t=time.time(); last=t
while time.time()-t<float(sys.argv[2]):
    k=len(got); rclpy.spin_once(n,timeout_sec=.1); last=time.time() if len(got)>k else last
    if got and time.time()-last>2.5: break
print(json.dumps(dict(unique=len(set(got)),n=len(got),corrupt=bad[0])),flush=True)
'''


def cyc(big): return ('<CycloneDDS><Domain id="any"><General><Interfaces><NetworkInterface address="127.0.0.1" multicast="false"/></Interfaces><AllowMulticast>false</AllowMulticast>' + ("<MaxMessageSize>65500B</MaxMessageSize><FragmentSize>63000B</FragmentSize>" if big else "") +
                      '</General><Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>60</MaxAutoParticipantIndex><Peers><Peer address="127.0.0.1"/></Peers></Discovery></Domain></CycloneDDS>')


def fast(shm):
    loc = "".join(f"<locator><udpv4><port>{p}</port><address>127.0.0.1</address></udpv4></locator>" for p in PORTS)
    return ('<?xml version="1.0" encoding="UTF-8"?><profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles"><transport_descriptors><transport_descriptor><transport_id>lo</transport_id><type>UDPv4</type><interfaceWhiteList><address>127.0.0.1</address></interfaceWhiteList><maxInitialPeersRange>60</maxInitialPeersRange></transport_descriptor>' +
            ("<transport_descriptor><transport_id>shm</transport_id><type>SHM</type><segment_size>16777216</segment_size></transport_descriptor>" if shm else "") + '</transport_descriptors><participant profile_name="x" is_default_profile="true"><rtps><userTransports>' + ("<transport_id>shm</transport_id>" if shm else "") +
            f'<transport_id>lo</transport_id></userTransports><useBuiltinTransports>false</useBuiltinTransports><builtin><metatrafficUnicastLocatorList><locator><udpv4><address>127.0.0.1</address></udpv4></locator></metatrafficUnicastLocatorList><initialPeersList>{loc}</initialPeersList></builtin></rtps></participant></profiles>')


def distro(d):
    c = f"limg-{d}"; sh("docker", "rm", "-f", c); sh("docker", "run", "-d", "--rm", "--name", c, "--network", "none", "--ipc", "private", "--shm-size", "512m", "--user", "1000:1000", "--entrypoint", "sleep", f"lablink-ros-env:{d}", "1500"); rows = []
    R = lambda e, *a, bg=False: subprocess.Popen(["docker", "exec", "-i"] + [x for k, v in dict(HOME="/tmp", ROS_DOMAIN_ID=DOM, **e).items() for x in ("-e", f"{k}={v}")] + [c, "bash", "-c", '. /opt/ros/*/setup.bash; exec "$@"', "_", *map(str, a)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    R({}, "bash", "-c", "umask 077; ros2 security create_keystore /tmp/ks; ros2 security create_enclave /tmp/ks /lablink").communicate()
    for s in (False, True): R({}, "tee", f"/tmp/f{int(s)}.xml").communicate(fast(s))
    for cfg in ("cyclone", "cyclone-big", "fast-udp", "fast-shm"):
        for keys in (False, True):
            for rel in ("be", "rel"):
                e = dict(RMW_IMPLEMENTATION="rmw_cyclonedds_cpp" if "cyc" in cfg else "rmw_fastrtps_cpp"); e["ROS_LOCALHOST_ONLY" if d == "humble" else "ROS_AUTOMATIC_DISCOVERY_RANGE"] = "0" if d == "humble" else "SYSTEM_DEFAULT"
                if "cyc" in cfg: e["CYCLONEDDS_URI"] = cyc("big" in cfg)
                else: e["FASTRTPS_DEFAULT_PROFILES_FILE"] = e["FASTDDS_DEFAULT_PROFILES_FILE"] = f"/tmp/f{int('shm' in cfg)}.xml"
                if keys: e.update(ROS_SECURITY_KEYSTORE="/tmp/ks", ROS_SECURITY_ENABLE="true", ROS_SECURITY_STRATEGY="Enforce", ROS_SECURITY_ENCLAVE_OVERRIDE="/lablink")
                s = R(e, "python3", "-c", SUB, rel, 30); p = R(e, "python3", "-c", PUB, rel, 921600, 30, 150); o, pe = p.communicate(timeout=60); so, se = s.communicate(timeout=60)
                r = dict(distro=d, cfg=cfg, keys=keys, qos=rel, sent=150, match=o.strip(), **(json.loads(so) if so.strip().startswith("{") else dict(err=(se + pe)[-200:]))); rows.append(r); print(json.dumps(r), flush=True)
    sh("docker", "rm", "-f", c); return rows


p = argparse.ArgumentParser(); p.add_argument("--distro", nargs="*", default=["humble", "jazzy", "lyrical"]); p.add_argument("--out"); A = p.parse_args()
with ThreadPoolExecutor(3) as ex: rows = sum(ex.map(distro, A.distro), [])
if A.out: open(A.out, "a").writelines(json.dumps(r) + "\n" for r in rows)
