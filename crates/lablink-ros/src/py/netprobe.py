# LabLink network probe. Plain UDP between two machines, no ROS and no root:
# which of unicast, multicast and fragmented datagrams get through, in the
# port range the ROS domain uses. Runs on both ends at the same time. The
# ports are ones DDS would only use for a machine's 61st participant, and
# the packets are not RTPS, so no ROS node ever parses them.
import json, select, socket, struct, subprocess, sys, time

C = json.loads(sys.argv[1])
G = "239.255.0.1"
BIG = 4  # large datagrams per round: enough to see a share get lost
R = {"large_each": BIG, "unicast_rx": 0, "multicast_rx": 0, "large_rx": 0, "sent": 0,
     "send_error": None, "ping": None, "error": None}
try:
    me, peer = C["me"], C["peer"]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((me, C["port"]))
    m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    m.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    m.bind((G, C["port"] + 1))
    try:
        m.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     struct.pack("4s4s", socket.inet_aton(G), socket.inet_aton(me)))
    except OSError as e:
        R["multicast_join_error"] = str(e)
    # Send from another port than the one listened on, as DDS does: a
    # stateful firewall lets replies to our own packets in, and would look
    # open if both directions used the same two ports.
    o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    o.bind((me, 0))
    o.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(me))
    o.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    o.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    u.setblocking(False)
    m.setblocking(False)
    tx, rx = C["tx_nonce"].encode(), C["rx_nonce"].encode()
    ping = None
    try:
        ping = subprocess.Popen(["ping", "-n", "-c", "3", "-i", "0.4", "-W", "1",
                                 "-I", me, peer], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        pass
    t0 = time.monotonic()
    end = t0 + float(C["duration"])
    nxt = 0
    ok_at = None
    while time.monotonic() < end:
        now = time.monotonic()
        # Early exit only after all three probe classes have arrived AND we have
        # kept sending for a 0.35s settle window so a late-starting peer also receives them.
        if ok_at is None and R["unicast_rx"] >= 1 and R["multicast_rx"] >= 1 and R["large_rx"] >= BIG:
            ok_at = now
        if ok_at is not None and now - ok_at >= 0.35:
            break
        # The last ones need time to arrive, or they would count as lost.
        if now >= nxt and end - now > 0.5:
            nxt = now + 0.15
            for data, to in ((b"LLN u " + tx, (peer, C["port"])),
                             (b"LLN m " + tx, (G, C["port"] + 1)),
                             ) + ((b"LLN l " + tx + b" " * 16000, (peer, C["port"])),) * BIG:
                try:
                    o.sendto(data, to)
                    R["sent"] += 1
                except OSError as e:
                    R["send_error"] = str(e)
        for s in select.select((u, m), (), (), 0.02)[0]:
            try:
                d, _ = s.recvfrom(65535)
            except OSError:
                continue
            p = d.split()
            if len(p) == 3 and p[0] == b"LLN" and p[2] == rx:
                k = {b"u": "unicast_rx", b"m": "multicast_rx", b"l": "large_rx"}.get(p[1])
                if k:
                    R[k] += 1
    if ping:
        try:
            out = ping.communicate(timeout=4)[0].decode("ascii", "replace")
            for w in out.split(","):
                if " received" in w:
                    R["ping"] = int(w.split()[0]) > 0
        except Exception:
            ping.kill()
except BaseException as e:
    R["error"] = (type(e).__name__ + ": " + str(e))[:300]
print("\n@@probe " + json.dumps(R), flush=True)
