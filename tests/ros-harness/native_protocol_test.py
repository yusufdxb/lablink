#!/usr/bin/env python3
"""Protocol, fault, decompression-limit, and backward-compatibility tests for
the compiled native C++ rclcpp ROS relay (`lablink-ros-relay`)."""
import json
import os
import re
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("LABLINK_RELAY_BIN", str(ROOT / "target/native-helpers/lablink-ros-relay-humble-x86_64")))
ROS_SETUP = os.environ.get("ROS_SETUP", "/opt/ros/humble/setup.bash")
MAGIC = b"\n@@LLRELAY1\n"
HELLO, OFFER, GONE, WANT, UNWANT, DATA, PING, PONG, MISSING, ACK, LOAD, CHUNK, DATA_Z = range(1, 14)


def spawn_native(cfg, domain=194):
    env = os.environ.copy()
    env["ROS_DOMAIN_ID"] = str(domain)
    env["RMW_IMPLEMENTATION"] = "rmw_cyclonedds_cpp"
    env["ROS_LOCALHOST_ONLY"] = "1"
    cmd = f"source {ROS_SETUP} && exec {shlex.quote(str(BIN))} {shlex.quote(json.dumps(cfg))}"
    return subprocess.Popen(
        ["bash", "--norc", "--noprofile", "-c", cmd],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def frame(kind, body):
    return struct.pack("<IB", len(body), kind) + body


def read_until_magic(stream):
    buf = b""
    while not buf.endswith(MAGIC):
        b = stream.read(1)
        if not b:
            raise RuntimeError("EOF before MAGIC")
        buf += b


def test_oversized_control_frame():
    p = spawn_native({"side": "here", "hex": "test0001", "send": [], "dead_s": 5})
    read_until_magic(p.stdout)
    p.stdin.write(MAGIC + frame(HELLO, b"{}") + frame(PING, b"x" * 5000))
    p.stdin.flush()
    _, err = p.communicate(timeout=5)
    assert p.returncode != 0, "expected non-zero exit on oversized control frame"
    assert b"oversized frame" in err, f"unexpected stderr: {err}"
    print("ok    oversized control frame ends the native relay cleanly")


def test_decompression_bomb_rejected():
    p = spawn_native({"side": "here", "hex": "test0002", "send": [], "dead_s": 5})
    read_until_magic(p.stdout)
    # 33 MB of zeros compresses to ~33 kB (< MAX_FRAME on wire), but expands > 32 MB!
    bomb = zlib.compress(b"\x00" * (33 * 1024 * 1024), 1)
    assert len(bomb) < 1024 * 1024
    p.stdin.write(MAGIC + frame(HELLO, b'{"caps":["chunk","z"]}') + frame(DATA_Z, bomb))
    p.stdin.flush()
    p.wait(timeout=5)
    err = p.stderr.read()
    assert p.returncode != 0, "expected non-zero exit on decompression bomb"
    assert b"oversized compressed frame" in err, f"unexpected stderr: {err}"
    print("ok    decompression bomb (> 32 MB) is rejected cleanly")


def test_legacy_peer_no_caps_and_short_payload_survives():
    p = spawn_native({"side": "here", "hex": "test0003", "send": [], "dead_s": 5})
    read_until_magic(p.stdout)
    # Send legacy HELLO {} (no caps), OFFER a topic, send a malformed <4-byte DATA, then PING.
    offer = json.dumps([1, "/test_legacy", "std_msgs/msg/String", False, False]).encode()
    bad_data = struct.pack("<IdQ", 1, time.monotonic(), 1) + b"ab"
    ping_ts = struct.pack("<d", time.monotonic())
    p.stdin.write(MAGIC + frame(HELLO, b"{}") + frame(OFFER, offer) + frame(DATA, bad_data) + frame(PING, ping_ts))
    p.stdin.flush()
    # Read frames until we see PONG, verifying relay stayed alive and never emitted CHUNK/DATA_Z.
    got_pong = False
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        hdr = p.stdout.read(5)
        if len(hdr) < 5:
            break
        n, kind = struct.unpack("<IB", hdr)
        body = p.stdout.read(n)
        assert kind not in (CHUNK, DATA_Z), f"sent {kind} to legacy peer without caps!"
        if kind == PONG and body == ping_ts:
            got_pong = True
            break
    p.terminate()
    p.wait(timeout=3)
    assert got_pong, "did not receive PONG after malformed short DATA"
    print("ok    legacy peer (no caps) and malformed short DATA handled safely")


def test_chunk_ack_pacing():
    p = spawn_native({"side": "here", "hex": "test0004", "send": [], "dead_s": 5})
    read_until_magic(p.stdout)
    # Read initial HELLO and verify chunk_ack capability is advertised.
    hdr = p.stdout.read(5)
    n, kind = struct.unpack("<IB", hdr)
    hello_body = p.stdout.read(n)
    assert kind == HELLO, f"expected HELLO first, got {kind}"
    caps = json.loads(hello_body.decode()).get("caps", [])
    assert "chunk_ack" in caps, f"missing chunk_ack capability in {caps}"
    # Negotiate chunk_ack and send first 16384-byte chunk of a 49152-byte message.
    # Verify relay emits an ACK immediately (per-chunk) without waiting for final chunk.
    ch1 = struct.pack("<IBI", 1, 1, 49152) + (b"A" * 16384)
    p.stdin.write(MAGIC + frame(HELLO, b'{"caps":["chunk","z","chunk_ack"]}') + frame(CHUNK, ch1))
    p.stdin.flush()
    got_ack = False
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        hdr = p.stdout.read(5)
        if len(hdr) < 5:
            break
        n, kind = struct.unpack("<IB", hdr)
        body = p.stdout.read(n)
        if kind == ACK and len(body) == 24:
            tot, _, _ = struct.unpack("<QQQ", body)
            if tot >= 16384:
                got_ack = True
                break
    p.terminate()
    p.wait(timeout=3)
    assert got_ack, "did not receive per-chunk ACK after first 16 kB chunk"
    print("ok    chunk_ack capability advertised and per-chunk ACK emitted")


def test_longer_message_than_declared():
    """The firmware of a GO2 appends fields its published definition does not
    have. Fast DDS refuses such a message; the local end leaves them out."""
    env = dict(os.environ, ROS_DOMAIN_ID="195", RMW_IMPLEMENTATION="rmw_fastrtps_cpp", ROS_LOCALHOST_ONLY="1")
    echo = subprocess.Popen(["bash", "-c", f"source {ROS_SETUP} && exec timeout 12 ros2 topic echo --no-daemon --once /tail geometry_msgs/msg/Point"], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    cfg = json.dumps({"side": "here", "hex": "test0005", "send": [], "dead_s": 20})
    p = subprocess.Popen(["bash", "-c", f"source {ROS_SETUP} && exec {shlex.quote(str(BIN))} {shlex.quote(cfg)}"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    threading.Thread(target=lambda: [None for _ in iter(lambda: p.stdout.read1(65536), b"")], daemon=True).start()
    status = []
    threading.Thread(target=lambda: [status.append(json.loads(l[8:])) for l in p.stderr if l.startswith(b"@@relay {")], daemon=True).start()
    p.stdin.write(MAGIC + frame(HELLO, b'{"caps":[],"runtime":"python"}') + frame(OFFER, b'[1,"/tail","geometry_msgs/msg/Point",false,false]'))
    # Reports from the other end are only text: nonsense in them counts as nothing.
    p.stdin.write(frame(LOAD, b'{"rate_bps":-5,"dropped":1e300,"lost":"x","dropped_by":{"/a\\"b":3,"/ok":7},"problems":[{"a":[1]}]}') + frame(LOAD, b"{") + frame(LOAD, b"[[[[[[[[[[1]]]]]]]]]]") + frame(MISSING, b'["a/msg/B","no type"]'))
    p.stdin.flush()
    body = b"\0\1\0\0" + struct.pack("<ddd", 1.5, 2.5, 3.5) + b"\x07" * 16
    for n in range(1, 60):
        p.stdin.write(frame(DATA, struct.pack("<IdQ", 1, time.clock_gettime(time.CLOCK_BOOTTIME), n) + body))
        p.stdin.flush()
        if echo.poll() is not None:
            break
        time.sleep(0.15)
    out = echo.communicate()[0]
    time.sleep(1.2)
    p.kill()
    assert "x: 1.5" in out and "z: 3.5" in out, f"not delivered: {out!r}"
    last = status[-1]
    assert last["robot_runtime"] == "python" and last["dropped_by"] == {"/ok": 7} and last["missing_on_robot"] == ["a/msg/B"] and last["rate_bps"] == 0, last
    print("ok    fields beyond the declared ones are left out, and a nonsensical report is harmless")


def latched(local):
    """A program that comes after a pause gets the current map, not the one
    that was kept from before."""
    env = dict(os.environ, ROS_DOMAIN_ID="196", RMW_IMPLEMENTATION="rmw_fastrtps_cpp", ROS_LOCALHOST_ONLY="1")
    cfg = json.dumps({"side": "here", "hex": "test0006", "send": [], "dead_s": 30})
    p = subprocess.Popen(["bash", "-c", f"source {ROS_SETUP} && exec {local} {shlex.quote(cfg)}"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    want, state = [], {"map": 1.0, "n": 0}

    def send():
        state["n"] += 1
        p.stdin.write(frame(DATA, struct.pack("<IdQ", 1, time.clock_gettime(time.CLOCK_BOOTTIME), state["n"]) + b"\0\1\0\0" + struct.pack("<ddd", state["map"], 0, 0)))
        p.stdin.flush()

    def read():
        read_until_magic(p.stdout)
        while True:
            h = p.stdout.read(5)
            if len(h) < 5:
                return
            n, kind = struct.unpack("<IB", h)
            p.stdout.read(n)
            if kind in (WANT, UNWANT):
                want.append(kind)
                if kind == WANT:
                    time.sleep(0.4)  # as long as a robot takes
                    send()
    threading.Thread(target=read, daemon=True).start()
    p.stdin.write(MAGIC + frame(HELLO, b"{}") + frame(OFFER, b'[1,"/m","geometry_msgs/msg/Point",false,true]'))
    p.stdin.flush()
    threading.Thread(target=lambda: [(time.sleep(1), p.stdin.write(frame(PING, struct.pack("<d", time.clock_gettime(time.CLOCK_BOOTTIME)))), p.stdin.flush()) for _ in range(40)], daemon=True).start()
    got = []
    for v in (1.0, 2.0):
        state["map"] = v
        o = subprocess.run(["bash", "-c", f"source {ROS_SETUP} && exec timeout 12 ros2 topic echo --no-daemon --once --qos-durability transient_local --qos-reliability reliable /m geometry_msgs/msg/Point"], env=env, capture_output=True, text=True).stdout
        got.append(o.split()[1] if o.split() else None)
        time.sleep(1.5)
    p.kill()
    assert got == ["1.0", "2.0"], f"{got}, {want}"


def test_latched_is_never_stale():
    latched(shlex.quote(str(BIN)))
    print("ok    whoever comes later gets the current latched message (compiled)")
    latched(f"python3 {shlex.quote(str(ROOT / 'crates/lablink-ros/src/py/relay.py'))}")
    print("ok    whoever comes later gets the current latched message (Python)")


def local_profile():
    # As LabLink sets DDS up for its local domain: shared memory, loopback.
    profile = tempfile.NamedTemporaryFile("w", suffix=".xml")
    profile.write('<?xml version="1.0" encoding="UTF-8"?><profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles"><transport_descriptors><transport_descriptor><transport_id>shm</transport_id><type>SHM</type><segment_size>67108864</segment_size></transport_descriptor><transport_descriptor><transport_id>lo</transport_id><type>UDPv4</type><interfaceWhiteList><address>127.0.0.1</address></interfaceWhiteList></transport_descriptor></transport_descriptors><participant profile_name="x" is_default_profile="true"><rtps><userTransports><transport_id>shm</transport_id><transport_id>lo</transport_id></userTransports><useBuiltinTransports>false</useBuiltinTransports></rtps></participant></profiles>')
    profile.flush()
    return profile


def last_message(local):
    """A camera's node ends right after its last image. What was delivered
    here must still reach a program that reads it a moment later. Ten nodes."""
    profile = local_profile()
    env = dict(os.environ, ROS_DOMAIN_ID="97", RMW_IMPLEMENTATION="rmw_fastrtps_cpp", FASTRTPS_DEFAULT_PROFILES_FILE=profile.name)
    sub = ("import rclpy,time\nfrom std_msgs.msg import UInt8MultiArray as M\nrclpy.init(); n=rclpy.create_node('s'); g=[]\n"
           "S=[n.create_subscription(M,'/m%d'%i,lambda m,i=i: (time.sleep(.05), g.append(i)),10) for i in range(10)]\nprint('up',flush=True); e=time.time()+14\n"
           "while time.time()<e and len(g)<10: rclpy.spin_once(n,timeout_sec=.1)\nprint(sorted(g),flush=True)")
    q = subprocess.Popen(["bash", "-c", f"source {ROS_SETUP} && exec python3 -c {shlex.quote(sub)}"], env=env, stdout=subprocess.PIPE, text=True)
    q.stdout.readline()
    cfg = json.dumps({"side": "here", "hex": "test0007", "send": [], "dead_s": 30})
    p = subprocess.Popen(["bash", "-c", f"source {ROS_SETUP} && exec {local} {shlex.quote(cfg)}"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    threading.Thread(target=lambda: [None for _ in iter(lambda: p.stdout.read1(65536), b"")], daemon=True).start()
    p.stdin.write(MAGIC + frame(HELLO, b"{}") + b"".join(frame(OFFER, json.dumps([i + 1, f"/m{i}", "std_msgs/msg/UInt8MultiArray", False, False]).encode()) for i in range(10)))
    p.stdin.flush()
    time.sleep(5)
    size = 3_000_000
    body = b"\0\1\0\0" + struct.pack("<III", 0, 0, size) + bytes(size)
    for i in range(10):
        p.stdin.write(frame(DATA, struct.pack("<IdQ", i + 1, time.clock_gettime(time.CLOCK_BOOTTIME), 1) + body) + frame(GONE, struct.pack("<I", i + 1)))
    p.stdin.flush()
    out = q.communicate(timeout=30)[0].strip()
    p.kill()
    assert out == str(list(range(10))), out


def test_last_message_survives_its_publisher():
    last_message(shlex.quote(str(BIN)))
    print("ok    the last message of a node that ends still arrives (compiled)")
    last_message(f"python3 {shlex.quote(str(ROOT / 'crates/lablink-ros/src/py/relay.py'))}")
    print("ok    the last message of a node that ends still arrives (Python)")


def no_memory_left(local):
    """A relay's shared memory is 64 MB. It goes with the relay: told to stop,
    left by the other end, or killed (then the next one takes it away)."""
    segments = lambda: {f for f in os.listdir("/dev/shm") if re.fullmatch(r"fast(rtps|dds)_[0-9a-f]{16}", f) and os.path.exists("/dev/shm/" + f) and os.stat("/dev/shm/" + f).st_size >= 64 << 20}
    profile = local_profile()
    env = dict(os.environ, ROS_DOMAIN_ID="98", RMW_IMPLEMENTATION="rmw_fastrtps_cpp", FASTRTPS_DEFAULT_PROFILES_FILE=profile.name)

    def start():
        p = subprocess.Popen(["bash", "-c", f"source {ROS_SETUP} && exec {local} {shlex.quote(json.dumps({'side': 'here', 'hex': 'test0008', 'send': [], 'dead_s': 30}))}"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        threading.Thread(target=lambda: [None for _ in iter(lambda: p.stdout.read1(65536), b"")], daemon=True).start()
        p.stdin.write(MAGIC + frame(HELLO, b"{}") + frame(OFFER, b'[1,"/m","geometry_msgs/msg/Point",false,true]'))
        p.stdin.flush()
        time.sleep(3)
        return p
    first = start()  # takes away what earlier runs may have left
    first.stdin.close()
    first.wait(5)
    before = segments()
    for how in ("closed", "SIGTERM", "SIGKILL"):
        p = start()
        assert len(segments() - before) == 1, (how, "its memory is not seen", segments() - before)
        t = time.time()
        p.stdin.close() if how == "closed" else p.send_signal(getattr(signal, how))
        p.wait(5)
        err = p.stderr.read()
        assert how == "SIGKILL" or (b"@@relay-end" in err and time.time() - t < 3), (how, time.time() - t, err[-300:])
        left = segments() - before
        assert len(left) == (how == "SIGKILL"), (how, left)
    p = start()
    now = segments() - before
    p.stdin.close()
    p.wait(5)
    assert len(now) == 1 and not now & left and not segments() - before, (now, left)


def test_no_memory_left():
    no_memory_left(shlex.quote(str(BIN)))
    print("ok    no shared memory stays behind (compiled)")
    no_memory_left(f"python3 {shlex.quote(str(ROOT / 'crates/lablink-ros/src/py/relay.py'))}")
    print("ok    no shared memory stays behind (Python)")


def main():
    if not BIN.exists():
        print(f"missing native binary: {BIN}", file=sys.stderr)
        sys.exit(2)
    test_oversized_control_frame()
    test_decompression_bomb_rejected()
    test_legacy_peer_no_caps_and_short_payload_survives()
    test_chunk_ack_pacing()
    test_longer_message_than_declared()
    test_latched_is_never_stale()
    test_last_message_survives_its_publisher()
    test_no_memory_left()
    print("ALL NATIVE PROTOCOL TESTS PASSED")


if __name__ == "__main__":
    main()
