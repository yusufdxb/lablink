"""Test use: UDP between one container here and one real machine that is on
the same userspace tailnet, as if the two were routed to each other. For
machines where nobody may create a tunnel device or change a route.

Datagrams really cross the network, encrypted by the tailnet, one for one:
none is repeated, none is confirmed, a lost one stays lost. TCP (SSH) does
not pass here. No multicast passes, as on any routed network.

  here, as root in the container:  wan.py near TAILNET_SOCK TAILNET_HOST PORT TOKEN NEAR_IP FAR_IP DOMAIN
  there, as an ordinary user:      wan.py far PORT TOKEN NEAR_IP FAR_IP DOMAIN

NEAR_IP must be an address that the far machine itself has on an interface
nobody uses (an idle docker0): what its programs send there reaches this
program, which carries it. FAR_IP is the far machine's own address. Both
sides keep a UDP port used on one side free on the other, because on the far
machine the two share one table of ports. Two programs that start at the same
moment would still take the same one, and the far one's answers would then
stay on its own machine, which no real network does: so the first four DDS
participants' ports of the domain are the far side's, the others the near's.
"""
import fcntl
import json
import os
import select
import socket
import struct
import sys
import time
import zlib

# WAN_TRACE=FILE: a line for every datagram: time, direction, source and
# destination port, length, who sent it (RTPS prefix) and what is in it.
TRACE = open(os.environ["WAN_TRACE"], "a", buffering=1 << 16) if os.environ.get("WAN_TRACE") else None
SUB = {6: "ACKNACK", 7: "HEARTBEAT", 8: "GAP", 9: "TS", 12: "INFOSRC", 14: "INFODST", 0x12: "NACKFRAG", 0x13: "HBFRAG", 0x15: "DATA", 0x16: "DATAFRAG", 1: "PAD"}


def trace(way, sp, dp, b):
    if not TRACE:
        return
    s, who = [], "-"
    if b[:4] == b"RTPS":
        who, k = b[8:20].hex(), 20
        while k + 4 <= len(b):
            kind, fl, n = b[k], b[k + 1], int.from_bytes(b[k + 2:k + 4], "little" if b[k + 1] & 1 else "big"); c = b[k + 4:k + 4 + (n or len(b))]; t = SUB.get(kind, hex(kind)); o = "little" if fl & 1 else "big"
            if kind in (0x15, 0x16) and len(c) >= 20:
                t += ":" + c[8:12].hex() + "#" + str(int.from_bytes(c[16:20], o))
            elif kind == 7 and len(c) >= 24:
                t += ":" + c[4:8].hex() + "#" + str(int.from_bytes(c[12:16], o)) + ".." + str(int.from_bytes(c[20:24], o))
            elif kind == 6 and len(c) >= 16:
                t += ":" + c[4:8].hex() + "@" + str(int.from_bytes(c[12:16], o))
            elif kind == 14:
                t += ":" + c[:12].hex()
            if t != "TS":
                s.append(t)
            if not n:
                break
            k += 4 + n
    TRACE.write(f"{time.time():.6f} {way} {sp} {dp} {len(b)} {who} {' '.join(s)}\n")


def share(domain, near):
    """The DDS ports only this side's programs may use (the other holds them)."""
    lo = 7400 + 250 * domain + 10
    return {lo + 2 * k + j for k in (range(4, 24) if near else range(4)) for j in (0, 1)}


H = struct.Struct("<8sIHHHBBH")  # token, id, source, destination, length, part, parts, checksum; port 0: control
# Small enough that the tailnet never has to split one: seen with larger ones
# is that pieces of two datagrams arrive mixed as one, which real UDP discards
# by its checksum. So each piece carries one, too, and a bad one is dropped.
PART = 1150


def frames(token, n, sport, dport, data):
    parts = [data[i:i + PART] for i in range(0, len(data), PART)] or [b""]
    return [H.pack(token, n & 0xffffffff, sport, dport, len(p), i, len(parts), check(n, i, p)) + p for i, p in enumerate(parts)]


def check(n, i, p):
    return zlib.crc32(p, (n * 256 + i) & 0xffffffff) & 0xffff


class Join:
    """Datagrams from their parts; incomplete ones are forgotten."""

    def __init__(self):
        self.d = {}

    def __call__(self, n, i, k, data):
        if k == 1:
            return data
        p = self.d.setdefault(n, {}); p[i] = data
        while len(self.d) > 64:
            self.d.pop(next(iter(self.d)))
        if len(p) < k or n not in self.d:
            return None
        del self.d[n]
        return b"".join(p[j] for j in range(k))


def ports(own=()):
    """UDP ports in use on this machine (IPv4), without this program's."""
    r = set()
    for l in open("/proc/net/udp").read().splitlines()[1:]:
        f = l.split(); a, p = f[1].split(":")
        if (a, int(p, 16)) not in own:
            r.add(int(p, 16))
    return r


def hexip(ip):
    return "%08X" % struct.unpack("<I", socket.inet_aton(ip))[0]


def stat(c, last=[0.0]):
    if TRACE:
        TRACE.flush()
    if time.time() - last[0] > 5:
        last[0] = time.time(); print(json.dumps(dict(t=round(last[0], 1), **c)), flush=True)


def far(port, token, near, me, domain):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((os.environ.get("WAN_BIND", "127.0.0.1"), port))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    ep = select.epoll(); ep.register(s, select.EPOLLIN)
    by_port, by_fd, seen, asked, busy = {}, {}, {}, set(), set()
    peer, n, join, told, heard = None, 0, Join(), 0.0, time.time()
    c = dict(to_far=0, to_near=0, bytes_far=0, bytes_near=0, refused=0, damaged=0)
    lo, hi = 7400 + 250 * domain, 7400 + 250 * domain + 250

    def mirror(p):
        seen[p] = time.time()
        if p in by_port:
            return by_port[p]
        x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); x.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        try:
            x.bind((near, p))
        except OSError:
            x.close(); trace("BUSY", p, 0, b""); busy.add(p); return None
        by_port[p] = x; by_fd[x.fileno()] = (x, p); ep.register(x, select.EPOLLIN); busy.discard(p); return x
    for p in share(domain, True):
        mirror(p)
    while time.time() - heard < 120:  # ends by itself when nobody is there
        for fd, _ in ep.poll(0.5):
            if fd == s.fileno():
                b, a = s.recvfrom(65535)
                if len(b) < H.size or b[:8] != token:
                    continue
                peer, heard = a, time.time()
                _, i, sp, dp, ln, k, m, x = H.unpack_from(b); b = b[H.size:H.size + ln]
                if len(b) != ln or check(i, k, b) != x:
                    c["damaged"] += 1; continue
                if not dp:
                    asked = set(json.loads(b)) | share(domain, True)
                    for p in asked:
                        mirror(p)
                    for p in [p for p in by_port if p not in asked and time.time() - seen[p] > 30]:
                        x = by_port.pop(p); ep.unregister(x); del by_fd[x.fileno()]; x.close()
                elif dp >= lo and (dp < hi or dp >= 32768) and (b := join(i, k, m, b)) is not None:
                    x = mirror(sp)
                    try:
                        trace("in", sp, dp, b); x.sendto(b, (me, dp)); c["to_far"] += 1; c["bytes_far"] += len(b)
                    except (OSError, AttributeError) as e:
                        c["refused"] += 1; trace("REFUSED " + type(e).__name__, sp, dp, b"")
            elif fd in by_fd:
                x, p = by_fd[fd]
                try:
                    b, a = x.recvfrom(65535)
                except OSError:
                    continue  # an ICMP error for something sent before
                if peer and a[0] == me:
                    trace("out", a[1], p, b); n += 1; c["to_near"] += 1; c["bytes_near"] += len(b)
                    for f in frames(token, n, a[1], p, b):
                        s.sendto(f, peer)
        if peer and time.time() - told > 0.3:
            told = time.time()
            use = [p for p in ports({(hexip(near), p) for p in by_port}) if lo <= p < hi]
            s.sendto(frames(token, 0, 0, 0, json.dumps(use).encode())[0], peer)
        stat(dict(c, ports=len(by_port), busy=sorted(busy)[:9]))


def dial(sock, host, port):
    if sock == "udp":  # both ends are containers here: the harness itself is tested
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((host, port)); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22); return s
    s = socket.socket(socket.AF_UNIX); s.connect(sock)
    s.sendall(f"POST /localapi/v0/dial HTTP/1.1\r\nHost: local-tailscaled.sock\r\nUpgrade: ts-dial\r\nConnection: upgrade\r\nDial-Host: {host}\r\n"
              f"Dial-Port: {port}\r\nDial-Network: udp\r\nContent-Length: 0\r\n\r\n".encode())
    h = b""
    while b"\r\n\r\n" not in h:
        d = s.recv(1)
        if not d:
            raise OSError("the tailnet refused: " + repr(h[:200]))
        h += d
    if b" 101 " not in h.split(b"\r\n")[0]:
        raise OSError(repr(h[:200]))
    return s


def near(sock, host, port, token, me, peer, domain):
    tun = os.open("/dev/net/tun", os.O_RDWR); fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22s", b"wan0", 0x1001, b""))
    os.system(f"ip addr add {me}/32 dev wan0; ip link set wan0 mtu 65000 up; ip route add {peer}/32 dev wan0 src {me}")
    s = dial(sock, host, port); buf = b""; n = 0; join = Join(); held = {}; told = 0.0
    ep = select.epoll(); ep.register(s, select.EPOLLIN); ep.register(tun, select.EPOLLIN)
    for p in share(domain, False):
        held[p] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); held[p].bind((me, p))
    c = dict(out=0, back=0, bytes_out=0, bytes_back=0, other=0, damaged=0)
    src, dst = socket.inet_aton(peer), socket.inet_aton(me)

    def send(f):
        # The daemon makes one datagram of what one read returns: wait until
        # it has taken the last one before writing the next.
        s.sendall(f)
        while sock != "udp" and struct.unpack("i", fcntl.ioctl(s, 0x5411, b"\0" * 4))[0]:
            pass

    while True:
        for fd, _ in ep.poll(0.1):
            if fd == tun:
                try:
                    b = os.read(tun, 65535)
                except OSError:  # a test took the interface down
                    time.sleep(0.05); continue
                hl = (b[0] & 15) * 4
                if b[0] >> 4 != 4 or b[9] != 17 or b[16:20] != src or struct.unpack(">H", b[6:8])[0] & 0x3fff:
                    c["other"] += 1; continue
                sp, dp, ln = struct.unpack(">HHH", b[hl:hl + 6]); n += 1; b = b[hl + 8:hl + ln]
                trace("out", sp, dp, b); c["out"] += 1; c["bytes_out"] += len(b)
                for f in frames(token, n, sp, dp, b):
                    send(f)
            else:
                d = s.recv(1 << 18)
                if not d:
                    raise SystemExit("the tailnet closed the path")
                buf += d
                while len(buf) >= H.size:
                    if buf[:8] != token:
                        i = buf.find(token, 1); buf = buf[i:] if i > 0 else b""; continue
                    _, i, sp, dp, ln, k, m, x = H.unpack_from(buf)
                    if len(buf) < H.size + ln:
                        break
                    b, buf = buf[H.size:H.size + ln], buf[H.size + ln:]
                    if check(i, k, b) != x:
                        c["damaged"] += 1; continue
                    if not dp:
                        want = set(json.loads(b)) | share(domain, False)
                        for p in [p for p in held if p not in want]:
                            held.pop(p).close()
                        for p in want - set(held):
                            x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            try:
                                x.bind((me, p)); held[p] = x
                            except OSError:
                                x.close()
                    elif (b := join(i, k, m, b)) is not None:
                        u = struct.pack(">HHHH", sp, dp, 8 + len(b), 0) + b
                        h = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0) + src + dst
                        t = sum(struct.unpack(">10H", h)); t = (t & 0xffff) + (t >> 16); t = (t & 0xffff) + (t >> 16)
                        
                        try:
                            trace("in", sp, dp, b); os.write(tun, h[:10] + struct.pack(">H", ~t & 0xffff) + h[12:] + u); c["back"] += 1; c["bytes_back"] += len(b)
                        except OSError:
                            pass  # down: lost, as on any interface
        if time.time() - told > 0.1:
            told = time.time()
            send(frames(token, 0, 0, 0, json.dumps(sorted(ports({(hexip(me), p) for p in held}))).encode())[0])
        stat(dict(c, held=sorted(held)[:9]))


a = sys.argv[2:]
if sys.argv[1] == "far":
    far(int(a[0]), bytes.fromhex(a[1]), a[2], a[3], int(a[4]))
else:
    near(a[0], a[1], int(a[2]), bytes.fromhex(a[3]), a[4], a[5], int(a[6]))
