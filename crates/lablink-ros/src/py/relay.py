# LabLink ROS relay. One copy runs on each end, joined by the pinned SSH
# session: frames on stdin and stdout, no socket, nothing installed. Each
# copy is a hidden node in its own machine's ROS environment, so DDS never
# crosses the network and the two ends may use different settings.
#
# Topics only. The robot offers what its nodes publish; a topic is subscribed
# there only while somebody listens to it here. From here to the robot only
# the topics the user named are carried, and LabLink's own probe topics.
import collections, ctypes, json, os, re, struct, sys, threading, time, zlib

C = json.loads(sys.argv[1])
HERE = C["side"] == "here"
MAGIC = b"\n@@LLRELAY1\n"
MAX_FRAME = 32 * 1024 * 1024
MAX_QUEUE = 8 * 1024 * 1024
MIN_WINDOW, MAX_WINDOW = 64 * 1024, 16 * 1024 * 1024
INIT_WINDOW = 256 * 1024
SMALL_FRAME = 4096
CHUNK_SIZE = 32768
Z_MIN_BYTES = 16384
QUEUE_S, LAG_S = 0.5, 0.12
STALE_S = 1.0  # a message this much later than usual is not published
MAX_CONTROL = 1024 * 1024
MAX_INBOX = 64 * 1024 * 1024
MAX_TOPICS = 300
# DDS keeps this many messages of a topic for us while this program has no
# CPU: half a second at 500 Hz. Fewer of the big types, they fill memory.
# What does not fit is lost, and counted (Wire, Ledger).
DEPTH, DEPTH_BIG = 250, 30
BIG = ("Image", "PointCloud", "Grid", "Costmap", "Map", "Mesh", "Octomap", "Marker", "Depth", "Tensor")
BEAT_S, DEAD_S = 1.0, float(C["dead_s"])
SEND = set(C["send"])
# Asked for by the user, for what the robot sends only: at most this many
# messages per second, and these cameras also as JPEG.
RATES, JPEG = C.get("rates", {}), C.get("jpeg", [])
PROBE = re.compile(r"/lablink_probe_[0-9a-f]{16}_(to_robot|to_here)$")
NAME = re.compile(r"(/[A-Za-z_][A-Za-z0-9_]*)+$")
TYPE = re.compile(r"[A-Za-z][A-Za-z0-9_]*/msg/[A-Za-z][A-Za-z0-9_]*$")

# Frames own the real stdout; anything a library prints goes to stderr.
out = os.dup(1)
os.dup2(2, 1)


last_words = [lambda: None]
finale = [None]  # takes DDS down in order: without that its shared memory stays behind
ended = []      # the code to end with, when another thread found that it is over


def sweep_memory():
    """The 64 MB of a relay that was killed. Fast DDS holds a lock on NAME_el
    while a segment is in use; only what nobody holds, of this user and of the
    size only a relay has, is removed."""
    import fcntl
    try:
        names = os.listdir("/dev/shm")
    except OSError:
        return
    for n in names:
        f = "/dev/shm/" + n
        try:
            if not re.match(r"fast(rtps|dds)_[0-9a-f]{16}$", n):
                continue
            s = os.lstat(f)
            if s.st_uid != os.getuid() or not 64 << 20 <= s.st_size <= 72 << 20:
                continue
            fd = os.open(f + "_el", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.unlink(f)
                os.unlink(f + "_el")
            finally:
                os.close(fd)
        except OSError:
            pass


def leave(code):
    """On the main thread, once everything is said."""
    # DDS may take its time, or for ever.
    threading.Thread(target=lambda: (time.sleep(1.5), os._exit(code)), daemon=True).start()
    try:
        finale[0] and finale[0]()
    finally:
        os._exit(code)


def die(why, code=3):
    if ended:  # somebody else is ending it
        time.sleep(3)
    try:
        last_words[0]()  # the final count: what is still under way is unknown
    except BaseException:
        pass
    try:
        sys.stderr.write("\n@@relay-end " + json.dumps(why) + "\n")
        sys.stderr.flush()
    finally:
        if threading.current_thread() is threading.main_thread():
            leave(code)
        ended.append(code)
        time.sleep(2.5)  # the main thread looks every 50 ms
        os._exit(code)


def clock():
    """Seconds, also while the machine sleeps; comparable on one machine."""
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


class Sender(threading.Thread):
    """Writes frames: control frames first, then messages.

    A link slower than the data must cost messages, not time: what waited
    longer than QUEUE_S is dropped, and only as much is under way (in the
    buffers of ssh and the network, out of reach here) as the other end
    acknowledges within about LAG_S. Topics take turns by bytes, so a camera
    cannot starve a small state topic."""

    def __init__(self):
        super().__init__(daemon=True)
        self.q, self.cv = collections.deque(), threading.Condition()
        self.topics = {}  # id -> [messages (time, frame, latched), bytes, turn, id]
        self.count = {}   # id -> [bytes sent, messages dropped], since the start
        self.probes, self.lost = set(), 0  # dropped, LabLink's own tests left out
        self.last = (time.monotonic(), 0, 0, {})
        self.size = self.turn = 0
        self.seq = {}                      # id -> number of the last message read
        self.read = self.sent = self.unwanted = 0  # LabLink's own tests left out
        self.confirmed = self.refused = 0  # what the other end said became of them
        self.dropped = self.bytes = self.control = self.messages = 0
        self.out = self.acked = 0          # bytes of messages, since the start
        self.way = collections.deque()     # (out after it, time it was written)
        self.window, self.base, self.full, self.changed = INIT_WINDOW, None, False, 0.0
        self.peer_caps = set()
        self.later = []       # GONE and OFFER that wait for the end of the message on its way
        self.inflight = None  # (msg_id, kind, body, offset) for chunked interleaving
        self.chunk_seq = 0
        self.z_skip = {}  # topic_id -> frames to skip zlib after an incompressible frame

    def put(self, kind, body):
        with self.cv:
            # Never dropped, so an end that stopped reading ends it.
            self.control += len(body) + 64
            if self.control > MAX_CONTROL:
                die("the other end does not read")
            self.q.append((kind, body))
            self.cv.notify()

    def message(self, i, raw, latched, age=0.0, best_effort=False):
        """`age`: seconds it has waited already. Every message read gets the
        next number of its topic, sent or not: the other end sees each gap."""
        with self.cv:
            n = self.seq[i] = self.seq.get(i, 0) + 1
            self.read += i not in self.probes
            body = HEAD.pack(i, clock() - age, n) + raw
            if len(body) > MAX_FRAME:
                self.lose(i)
                return
            t = self.topics.setdefault(i, [collections.deque(), 0, 0, i])
            # QoS-aware freshness: for best-effort bulk streams (> SMALL_FRAME),
            # keep only the latest frame in the queue so congestion drops stale
            # frames immediately instead of building multi-hundred-ms backlogs.
            if best_effort and not latched and len(body) > SMALL_FRAME:
                while t[0] and not t[0][0][2]:
                    self.drop(t)
            while self.size and self.size + len(body) > MAX_QUEUE:
                # A latched message may be sent only once: others go first.
                v = [x for x in self.topics.values() if x[0] and not x[0][0][2]]
                if not v and not latched:
                    self.lose(i)
                    return
                self.drop(max(v or self.topics.values(), key=lambda x: x[1]))
            if not t[0]:
                t[2] = max(t[2], self.turn)
            t[0].append((time.monotonic(), body, latched))
            t[1] += len(body)
            self.size += len(body)
            self.cv.notify()

    def drop(self, t):
        n = len(t[0].popleft()[1])
        t[1] -= n
        self.size -= n
        self.lose(t[3])

    def lose(self, i, n=1):
        self.dropped += n
        self.lost += n * (i not in self.probes)
        self.count.setdefault(i, [0, 0])[1] += n

    def ordered(self, kind, body, i=None):
        """GONE of topic `i` after the rest of its message that is on its
        way, which nobody could place any more otherwise; and what follows
        after that."""
        with self.cv:
            if self.inflight and (self.later or self.inflight[4] == i):
                self.later.append((kind, body))
                return
        self.put(kind, body)

    def waiting(self, i):
        with self.cv:
            return i in self.topics and bool(self.topics[i][0])

    def forget(self, i, gone):
        """Nobody wants topic `i` any more, or it is `gone` for good."""
        with self.cv:
            t = self.topics.pop(i, None)
            if t:
                self.size -= t[1]
                for _ in t[0]:
                    if HERE or gone:
                        self.lose(i)
                    else:  # nobody there listens any more
                        self.unwanted += i not in self.probes
            if gone:
                self.count.pop(i, None)
                self.seq.pop(i, None)
                self.z_skip.pop(i, None)
                self.probes.discard(i)

    def ack(self, total, done, refused):
        """The other end has handled `total` bytes of messages: published
        `done` messages, and refused to publish some."""
        with self.cv:
            # Never more than was sent, whatever it says.
            self.confirmed = max(self.confirmed, min(done, self.sent))
            self.refused = max(self.refused, min(refused, self.sent - self.confirmed))
            now = at = time.monotonic()
            while self.way and self.way[0][0] <= total:
                at = self.way.popleft()[1]
            self.acked = max(self.acked, min(total, self.out))
            lag = now - at
            if lag > 0:
                self.base = lag if self.base is None else min(self.base, lag)
                if now - self.changed > lag:
                    if lag > self.base + LAG_S:
                        self.window, self.changed = max(MIN_WINDOW, self.window * 7 // 10), now
                    elif self.full:
                        self.window, self.changed = min(MAX_WINDOW, self.window * 5 // 4), now
                    self.full = False
            self.cv.notify()

    def load(self, names):
        """What the link carried since the last call. It is full when
        messages were dropped meanwhile; then its rate is what it can do."""
        with self.cv:
            now, (then, acked, dropped, sent) = time.monotonic(), self.last
            s = max(now - then, 0.001)
            self.last = (now, self.acked, self.dropped, {i: c[0] for i, c in self.count.items()})
            top = lambda d: dict(sorted(((names[i], n) for i, n in d.items() if n > 0 and i in names),
                                        key=lambda x: -x[1])[:5])
            return {"rate_bps": int((self.acked - acked) * 8 / s), "full": self.dropped > dropped, "dropped": self.lost,
                    "dropped_by": top({i: self.count.get(i, [0, 0])[1] + (ledgers[i].lost if i in ledgers else 0)
                                       for i in set(self.count) | set(ledgers)}),
                    "traffic_bps": top({i: int((c[0] - sent.get(i, 0)) * 8 / s) for i, c in self.count.items()})}

    def next(self):
        """The next frame, or None when there is nothing to send yet."""
        if self.q:
            kind, body = self.q.popleft()
            self.control -= len(body) + 64
            return kind, body
        now = time.monotonic()
        for t in self.topics.values():
            while t[0] and not t[0][0][2] and now - t[0][0][0] > QUEUE_S:
                self.drop(t)
        ready = [t for t in self.topics.values() if t[0]]
        # Priority scheduling: small state/command frames (<= SMALL_FRAME)
        # preempt bulk sensor frames and bypass the bulk congestion window
        # (up to a bounded headroom) so cameras/LiDAR never starve state or commands.
        # Never preempt an in-flight chunked frame of the *same* topic (would reorder seq).
        inflight_topic = self.inflight[4] if self.inflight is not None else None
        small = [t for t in ready if len(t[0][0][1]) <= SMALL_FRAME and t[3] != inflight_topic]
        if small and self.out - self.acked < self.window + 1024 * 1024:
            t = min(small, key=lambda t: t[2])
        elif self.inflight is not None:
            # Continue an in-progress chunked bulk frame before starting a new one.
            mid, orig_kind, body, off, tid = self.inflight
            end = min(len(body), off + CHUNK_SIZE)
            flags = (1 if off == 0 else 0) | (2 if end == len(body) else 0)
            if orig_kind == DATA_Z:
                flags |= 4
            chunk = struct.pack("<IBI", mid, flags, len(body)) + body[off:end]
            self.inflight = None if end == len(body) else (mid, orig_kind, body, end, tid)
            if not self.inflight:
                self.control += sum(len(b) + 64 for _, b in self.later)
                self.q.extend(self.later)
                self.later = []
            return CHUNK, chunk
        elif not ready:
            return None
        else:
            if self.out - self.acked >= self.window:
                self.full = True
                return None
            t = min(ready, key=lambda t: t[2])
        self.turn = max(self.turn, t[2])
        body = t[0].popleft()[1]
        t[1] -= len(body)
        t[2] += len(body)
        self.size -= len(body)
        self.out += len(body)
        self.messages += 1
        self.sent += t[3] not in self.probes
        self.count.setdefault(t[3], [0, 0])[0] += len(body)
        self.way.append((self.out, now))
        kind = DATA
        if "z" in self.peer_caps and len(body) >= Z_MIN_BYTES:
            skip = self.z_skip.get(t[3], 0)
            if skip > 0:
                self.z_skip[t[3]] = skip - 1
            else:
                # Sample first 4 kB before compressing the whole frame: avoids
                # wasting CPU on incompressible streams (JPEG, H.264, noise).
                sample = body[:4096]
                if len(zlib.compress(sample, 1)) * 100 < len(sample) * 90:
                    z = zlib.compress(body, 1)
                    if len(z) * 100 < len(body) * 85:
                        body, kind = z, DATA_Z
                    else:
                        self.z_skip[t[3]] = 50
                else:
                    self.z_skip[t[3]] = 50
        if "chunk" in self.peer_caps and len(body) > CHUNK_SIZE:
            self.chunk_seq = (self.chunk_seq + 1) & 0xFFFFFFFF
            mid = self.chunk_seq
            flags = 1 | (4 if kind == DATA_Z else 0)
            chunk = struct.pack("<IBI", mid, flags, len(body)) + body[:CHUNK_SIZE]
            self.inflight = (mid, kind, body, CHUNK_SIZE, t[3])
            return CHUNK, chunk
        return kind, body

    def run(self):
        try:
            write(MAGIC)
            while True:
                with self.cv:
                    while (f := self.next()) is None:
                        self.cv.wait(0.1 if (self.size or self.inflight) else None)
                write(struct.pack("<IB", len(f[1]), f[0]) + f[1])
                self.bytes += len(f[1]) + 5
        except OSError:
            die("the other end closed the session")


class Age:
    """How much later than the fastest one so far a frame arrived. The two
    clocks are unrelated; the reference moves up only as fast as clocks can
    drift apart, so a delay that lasts never becomes the normal one."""

    def __init__(self):
        self.ref, self.at = None, clock()

    def late(self, stamp):
        t = clock()
        d = t - stamp
        self.ref = d if self.ref is None else min(self.ref + 6e-4 * (t - self.at), d)
        self.at = t
        return d - self.ref


class Stalls(threading.Thread):
    """Notices when this program had no CPU: when it ran again, and how long
    before that it first stood still."""

    def __init__(self):
        super().__init__(daemon=True)
        self.end, self.length, self.beat, self.longest = 0.0, 0.0, clock(), 0.0
        self.slept = -1e9  # when it last ran again after a second or more

    def look(self):
        now, t = clock(), self.beat
        if now - t > 0.15:
            # Catching up afterwards makes short ones: part of the same.
            begin = self.end - self.length if t - self.end < 2 else t
            self.end, self.length = now, now - begin
            self.longest = max(self.longest, now - t)
            if now - t > 1.0:
                self.slept = now
        self.beat = max(self.beat, now)

    def run(self):
        while True:
            time.sleep(0.05)
            self.look()


# Fast DDS takes a reader that does not read for a second for dead, and may
# never deliver from some publishers again, without a word.
FAST_STALL_S = 0.9
# When this program stood still, DDS wakes up believing that the nodes around
# it are gone, and finds them again within its announcement period. So long
# nobody counts as gone.
GRACE_S = 15.0
FORCE_S = 6.0   # judged by then, however busy this computer is
SETTLE_S = 2.0  # a message not here this long after a later one is lost
JOIN_S = 1.0  # by then a subscription is known to the publishers there were


class Wire(threading.Thread):
    """The sequence numbers the publishers themselves put on their messages.

    ROS 2 on Cyclone DDS hands out neither these numbers nor a "message
    lost" event, so what DDS lost before this program came to read it would
    go unnoticed. Cyclone DDS writes them, with the publisher's identity and
    the time of publication, to its own trace for every packet it receives.
    The trace goes into memory of this process: writing it never blocks, and
    what has been read is given back at once."""

    LINE = re.compile(
        rb"^([\d.]+) \[\d+\] +([\w.]+): (?:\w*delete_proxy_writer \(([0-9a-f:]+)\)|HDR\(|INFOTS\((?:(\d+)\.(\d{9})|)"
        rb"|DATA(?:FRAG)?\(([0-9a-f:]+) -> \S+ #(\d+)"
        rb"|HEARTBEAT\(F?#\d+:\d+\.\.(\d+) +(?:L\(\S+ \S+\) *)?([0-9a-f:]+) ->"
        rb"|SEDP ST0 ([0-9a-f:]+) (reliable|best-effort) \S+ writer [^(\n]*\([^)\n]*\)\.rt(/\S+)/[^/\s]+ )", re.M)
    BACKLOG = 64 * 1024 * 1024

    def __init__(self):
        super().__init__(daemon=True)
        self.fd = os.memfd_create("lablink-trace")
        self.at, self.rest, self.stamp = 0, b"", {}
        self.caught = clock()                 # all that was written before is read
        self.writers = {}                     # publisher -> (topic, reliable)
        self.events = collections.deque()     # (publisher, number, time or None, when read, when received)
        self.skipped, self.names, self.error = 0, set(), None
        self.punch = ctypes.CDLL(None, use_errno=True).fallocate
        self.punch.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]

    def config(self):
        return ("<CycloneDDS><Domain><Tracing><Category>trace</Category><AppendToFile>true</AppendToFile>"
                "<OutputFile>/proc/self/fd/%d</OutputFile></Tracing></Domain></CycloneDDS>" % self.fd)

    def step(self):
        """Read what is new; True if there is more."""
        now = clock()
        size = os.fstat(self.fd).st_size
        if size - self.at > self.BACKLOG:  # hopelessly behind: say so, go on from here
            self.skipped, self.rest = self.skipped + 1, b""
            old, self.at = self.at, size
            self.punch(self.fd, 3, old, size - old)
            return False
        b = os.pread(self.fd, 1 << 20, self.at)
        if not b:
            self.caught = now
            return False
        # 3: punch a hole, keep the size. The memory is free again.
        if self.punch(self.fd, 3, self.at, len(b)):
            raise OSError(ctypes.get_errno(), "cannot free the trace")
        self.at += len(b)
        b = self.rest + b
        end = b.rfind(b"\n") + 1
        self.rest = b[end:] if len(b) - end < 1 << 20 else b""
        for m in self.LINE.finditer(b, 0, end):
            came, thread, dead, s, ns, w, n, last, hw, new, rel, topic = m.groups()
            if w:
                x = self.writers.get(w)
                if x and x[0] in self.names:
                    self.events.append((w, int(n), self.stamp.get(thread), now, float(came)))
            elif s:
                self.stamp[thread] = int(s) * 1000000000 + int(ns)
            elif last:
                x = self.writers.get(hw)
                if x and x[0] in self.names:
                    self.events.append((hw, int(last), None, now, float(came)))
            elif new:
                if len(self.writers) > 20000:
                    self.writers.clear()
                self.writers[new] = (topic.decode(errors="replace"), rel == b"reliable")
            elif dead:
                self.events.append((dead, None, None, now, float(came)))
            else:  # a new packet, or a time that is none
                self.stamp.pop(thread, None)
        if size <= self.at:
            self.caught = now
        return size > self.at

    def run(self):
        try:
            while True:
                if not self.step():
                    time.sleep(0.1)
        except BaseException as e:
            self.error = type(e).__name__ + ": " + str(e)[:200]
            # Nobody reads any more: do not let it grow.
            while True:
                size = os.fstat(self.fd).st_size
                self.punch(self.fd, 3, 0, size)
                time.sleep(0.5)


class Stream:
    """The messages of one publisher on one topic."""

    def __init__(self, reliable, now):
        self.reliable, self.born, self.seen, self.heard = reliable, now, now, now
        self.first = self.top = None      # numbers seen on the wire
        self.done = self.best = None      # judged up to here; highest one read
        self.taken, self.missing = set(), collections.OrderedDict()
        self.marks = collections.deque()  # (time, top then)
        self.tail = self.dead = False
        self.handed = False               # a later subscription goes on from here
        self.unread = 0                   # seen on the wire, none ever read


class Ledger:
    """What became of the messages published on one topic before this
    program read them, for each publisher by its own numbers. Counting
    starts with the first message read from a publisher."""

    def __init__(self, name, depth, best_effort):
        self.name, self.depth, self.best_effort, self.streams = name, depth, best_effort, {}
        self.stamps = collections.OrderedDict()   # time of publication -> {(publisher, number)}
        self.waiting = collections.deque()        # (time of publication, when read)
        self.lost = self.unsure = self.unmatched = 0
        self.born, self.since = clock(), time.time()
        self.delayed = self.reordered = self.doubled = 0
        self.reads = collections.deque(maxlen=depth)
        self.full = False
        # Fast DDS: last message read, publishers, lost by its own count and
        # by the numbers, and holes nobody accounted for yet.
        self.last, self.tail, self.pubs = -1e9, False, None
        self.told = self.counted = 0
        self.numbers, self.stamp, self.usual, self.holes = {}, 0.0, 0.0, []

    # -- Fast DDS: it counts by the same numbers, but not what a full queue
    # overwrote, and sometimes it forgets a publisher while we stand still
    # and starts anew. From ROS 2 Jazzy on a message brings its number, from
    # Lyrical on its publisher, too: then both counts are made, and the
    # higher one is right. Without: a message that had arrived before the one
    # `depth` earlier was read shows that the queue was full, and a hole in
    # the times of publication while we stood still, with nothing counted,
    # that something is not known.
    def event(self, info):
        self.told += info.total_count_change
        self.lost = max(self.told, self.counted)

    def queue(self, received, stamp, n, gid):
        now = time.time()
        was, self.full = self.full, bool(received and len(self.reads) == self.depth and received / 1e9 < self.reads[0])
        self.reads.append(now)
        self.last = clock()
        w = str(gid) if gid else "" if self.pubs and len(self.pubs) == 1 else None
        if isinstance(n, int) and w is not None:
            last = self.numbers.get(w)
            if last is None and n > 1 and clock() - self.born > JOIN_S:
                self.unsure += 1  # came later: were these sent to us?
            if last is not None and n > last:
                self.counted += n - last - 1
                self.lost = max(self.told, self.counted)
                self.numbers[w] = n
            elif n == last:
                self.doubled += 1
            elif last is not None and w:  # late, and counted as lost before
                self.counted, self.reordered = max(0, self.counted - 1), self.reordered + 1
                self.lost = max(self.told, self.counted)
            else:
                self.numbers[w] = n
            return
        self.numbers.clear()
        self.unsure += self.full and not was
        gap, self.stamp = stamp / 1e9 - self.stamp if stamp and self.stamp else 0.0, (stamp or 0) / 1e9
        if gap > max(0.1, 5 * self.usual) and self.last - stalls.end < 1.0:
            self.holes.append((self.last, self.told))
        elif gap > 0:
            self.usual = max(gap, self.usual * 0.99)

    def known(self, infos, gap):
        """A publisher that vanished after we stood still may have sent
        something meanwhile that nobody will ever repeat."""
        now, was = {bytes(i.endpoint_gid) for i in infos or ()}, self.pubs
        self.pubs = now
        if was and gap[1] > clock() - 30:
            self.unsure += len(was - now)

    # -- Cyclone DDS: from its trace.
    def take(self, stamp):
        self.waiting.append((stamp, clock()))

    def wire(self, w, reliable, n, stamp, now):
        s = self.streams.get(w)
        if n is None:
            if s:
                s.dead = True
            return
        if not s:
            if stamp is None:
                return
            s = self.streams[w] = Stream(reliable, now)
        s.heard, s.dead = now, False
        if stamp is not None:
            s.seen = now
            s.first = n if s.first is None else min(s.first, n)
            self.stamps.setdefault(stamp, set()).add((w, n))
        s.top = n if s.top is None else max(s.top, n)

    def got(self, w, n):
        s = self.streams.get(w)
        if not s:
            return
        if s.done is None:
            # Counting starts with the first message read, but for a
            # publisher that came later or was known before: with the first
            # one it sent since.
            was = before(w)
            first = was + 1 if was is not None else s.first if s.born > self.born + SETTLE_S or s.unread else n
            if was is None and first > 1 and s.born > self.born + SETTLE_S:
                self.unsure += 1  # were those before sent to us, too?
            s.done, s.best = min(first, n) - 1, n - 1
            self.unsure -= s.unread
            s.unread = 0
        if n <= s.done:
            if n in s.missing:  # it was only late
                del s.missing[n]
                self.lost -= 1
                self.delayed += 1
            elif n < s.best:
                self.reordered += 1
            else:
                self.doubled += 1
            return
        if n in s.taken:
            self.doubled += 1
        self.reordered += n < s.best
        s.best = max(s.best, n)
        s.taken.add(n)

    def ended(self, x, last, now, gap, wait=SETTLE_S):
        """Nobody can know what a publisher sent last if it was sending
        until this program stood still, or until datagrams were dropped
        (`gap`: from, to), and nothing came from it since. A reliable one
        that lives would have said. What waited in the buffers is read in
        the first moment after `to`."""
        new = x.tail
        if last > gap[1] + 0.5:
            new = False
        elif now - gap[1] > wait and last > gap[0] - 2:
            new = True
        self.unsure += new - x.tail
        x.tail = new

    def open(self):
        """Published more than a moment ago, neither read nor judged yet."""
        n, now = 0, clock()
        for s in self.streams.values():
            top = max([t for at, t in s.marks if at < now - 1.0], default=0) if s.done is not None else 0
            if top > s.done if s.done is not None else False:
                n += top - s.done - sum(1 for x in s.taken if x <= top)
        return n

    def end(self, now, gap, gone):
        """The last account, when the subscription ends: because nobody
        publishes any more (`gone`), or nobody listens."""
        for w, s in self.streams.items():
            if s.done is None:
                if s.first is not None and (gone or now - s.born > 0.5):
                    self.unsure += s.top - s.first + 1 - s.unread
                continue
            if gone:  # what has not been read by now never will be
                self.lost += max(0, s.top - s.done - len(s.taken))
                self.ended(s, s.heard, now, gap, 0)
                if not s.handed:
                    former[w] = (s.top, now)  # it may come back, offered anew
            else:
                # Between two that were read: lost. After the last one read:
                # not known, but for the moment in which the listener left.
                self.lost += max(0, s.best - s.done - sum(1 for n in s.taken if n <= s.best))
                top = max([t for at, t in s.marks if at < now - 1.0], default=0)
                self.unsure += max(0, top - s.best)
        while len(former) > 1000:
            former.popitem(last=False)
        # Read a moment ago, and not found in the trace.
        k = min(len(self.waiting) + self.unmatched, self.lost)
        if wire:
            self.lost, self.unsure = self.lost - k, self.unsure + k
        self.unsure += sum(h[1] == self.told for h in self.holes)

    def settle(self, now, calm, gap):
        """`calm`: this program has had CPU for long enough to have read
        what there was."""
        if self.best_effort and not wire:
            self.ended(self, self.last, now, gap)
        while self.holes and now - self.holes[0][0] > SETTLE_S:
            self.unsure += self.holes.pop(0)[1] == self.told
        for _ in range(len(self.waiting)):  # Cyclone DDS from here on
            stamp, at = self.waiting.popleft()
            c = self.stamps.get(stamp)
            if c:
                x = min(c, key=lambda y: y[1])
                c.discard(x)
                if not c:
                    del self.stamps[stamp]
                self.got(*x)
            elif now - at < SETTLE_S:
                self.waiting.append((stamp, at))
            else:
                self.unmatched += 1
        while len(self.stamps) > 20000:
            self.stamps.popitem(last=False)
        for w, s in list(self.streams.items()):
            if s.done is None:
                if now - s.born > 2 * SETTLE_S and s.first is not None:
                    # Seen on the network and never read.
                    n = s.top - s.first + 1
                    self.unsure, s.unread = self.unsure + n - s.unread, n
                continue
            s.marks.append((now, s.top))
            top = None
            while s.marks and s.marks[0][0] < now - (SETTLE_S if calm else FORCE_S):
                top = s.marks.popleft()[1]
            if top is not None and top > s.done:
                here = {n for n in s.taken if n <= top}
                gone = top - s.done - len(here)
                if gone:
                    # Read, but not found in the trace: some of these.
                    k = min(gone, self.unmatched)
                    self.unmatched -= k
                    self.unsure += k
                    self.lost += gone - k
                    if gone < 100000:
                        for n in range(s.done + 1, top + 1):
                            if n not in here:
                                s.missing[n] = None
                        while len(s.missing) > 20000:
                            s.missing.popitem(last=False)
                s.taken -= here
                s.done = top
            # A reliable one tells its last number only to reliable readers.
            if self.best_effort or not s.reliable or s.dead:
                self.ended(s, s.heard, now, gap)
            if s.top == s.done and (now - s.seen > 3600 or s.dead and now - s.heard > 40):
                del self.streams[w]


class Drops:
    """Datagrams the kernel dropped because our receive buffers were full."""

    def __init__(self):
        self.total, self.at = None, -1e9

    def look(self):
        try:
            mine = set()
            for f in os.listdir("/proc/self/fd"):
                try:
                    l = os.readlink("/proc/self/fd/" + f)
                except OSError:
                    continue
                if l.startswith("socket:["):
                    mine.add(l[8:-1])
            n = 0
            for p in ("/proc/self/net/udp", "/proc/self/net/udp6"):
                if os.path.exists(p):
                    with open(p) as f:
                        n += sum(int(x[-1]) for x in map(str.split, list(f)[1:]) if x[9] in mine)
        except (OSError, ValueError, IndexError):
            return
        if self.total is not None and n > self.total:
            self.at = clock()
        self.total = n


def write(b):
    v = memoryview(b)
    while v:
        v = v[os.write(out, v):]


HEAD = struct.Struct("<IdQ")  # topic, when it was sent, its number
HELLO, OFFER, GONE, WANT, UNWANT, DATA, PING, PONG, MISSING, ACK, LOAD, CHUNK, DATA_Z = range(1, 14)
inbox, last_rx, rx_bytes = collections.deque(), [time.monotonic()], [0]
inbox_in, inbox_out = [0], [0]  # bytes; one writer each


def read_exact(n):
    parts = []
    while n:
        b = os.read(0, min(n, 1 << 20))
        if not b:
            die("the other end closed the session")
        last_rx[0] = time.monotonic()
        parts.append(b)
        n -= len(b)
    return b"".join(parts)


def reader(trigger):
    try:
        # A login shell may print something first.
        seen, limit = b"", 65536
        while not seen.endswith(MAGIC):
            seen = (seen + read_exact(1))[-len(MAGIC):]
            limit -= 1
            if limit < 0:
                die("the other end does not speak the relay protocol")
        while True:
            n, kind = struct.unpack("<IB", read_exact(5))
            if n > MAX_FRAME or (kind not in (DATA, CHUNK, DATA_Z) and n > 4096):
                die("oversized frame")
            body = read_exact(n)
            rx_bytes[0] += n + 5
            inbox_in[0] += n
            inbox.append((kind, body))
            trigger()
            while len(inbox) > 2000 or inbox_in[0] - inbox_out[0] > MAX_INBOX:
                time.sleep(0.005)
    except OSError as e:
        die("read failed: " + str(e))


try:
    import rclpy
    from rclpy.executors import SingleThreadedExecutor
    from rclpy.node import Node
    from rclpy.qos import (DurabilityPolicy, HistoryPolicy, QoSProfile,
                           ReliabilityPolicy)
    from rclpy.serialization import deserialize_message, serialize_message
    try:
        from rclpy.event_handler import SubscriptionEventCallbacks
    except ImportError:  # Humble
        from rclpy.qos_event import SubscriptionEventCallbacks
    from rosidl_runtime_py.utilities import get_message

    RMW = rclpy.get_rmw_implementation_identifier()
    wire, NO_COUNT = None, ""
    if "cyclonedds" in RMW:
        try:
            wire = Wire()
            # A list: the later one wins, all else stays as it is.
            u = os.environ.get("CYCLONEDDS_URI", "").strip().rstrip(",")
            os.environ["CYCLONEDDS_URI"] = (u + "," if u else "") + wire.config()
            wire.start()
        except Exception as e:
            wire, NO_COUNT = None, "no sequence numbers: " + str(e)[:100]
    elif "fastrtps" not in RMW:
        NO_COUNT = "no sequence numbers from " + RMW
    if HERE:
        sweep_memory()
    rclpy.init(args=["--ros-args", "--disable-external-lib-logs"])
    node = Node("_lablink_relay_" + C["hex"], enable_rosout=False,
                start_parameter_services=False, use_global_arguments=False)
except BaseException as e:
    die("a ROS node cannot start: " + (type(e).__name__ + ": " + str(e))[:400], 4)

stamped = [{}]  # what is known about the message being handled


class Executor(SingleThreadedExecutor):
    """Keeps what rclpy throws away in Humble: the information that comes
    with a message. Later versions hand it to the callback."""

    def _take_subscription(self, sub):
        with sub.handle:
            r = sub.handle.take_message(sub.msg_type, sub.raw)
        stamped[0] = r[1] if r else {}
        return r[0] if r else None


INFO = hasattr(rclpy.subscription.Subscription, "CallbackType")
ex = SingleThreadedExecutor() if INFO else Executor()
ex.add_node(node)
tx = Sender()
stalls = Stalls()
drops = Drops()
dazed = lambda: clock() - stalls.slept < GRACE_S
ledgers = {}  # id -> Ledger of a topic subscribed here
closed = collections.Counter()  # the sums of those that ended
closing = []  # [Ledger, gone, when, wall clock]: ended, but the trace is not read up to there
offers = {}   # name -> [id, type, qos, subscription or None, made from]: carried away from here
imports = {}  # id -> [name, publisher, wanted, must be re-encoded, type, latched, last number, best effort]: brought here
skipped = set()   # types this end cannot load
differs = set()   # types that are laid out differently at the two ends
layouts = {}
BASIC = {"float": 1, "double": 2, "long double": 3, "char": 4, "wchar": 5, "boolean": 6, "octet": 7, "uint8": 8, "int8": 9,
         "uint16": 10, "int16": 11, "uint32": 12, "int32": 13, "uint64": 14, "int64": 15}


def layout_of(T, depth=0):
    """How its messages are laid out. The same words as in lablink_ros_relay.cpp."""
    out = "{"
    for f, t in zip(T.get_fields_and_field_types(), T.SLOT_TYPES) if depth < 20 else ():
        size = ""
        if hasattr(t, "value_type"):
            most = getattr(t, "maximum_size", None)
            size = "[<%d]" % most if most is not None else "[%d]" % getattr(t, "size", 0)
            t = t.value_type
        bound = getattr(t, "maximum_size", None)
        if hasattr(t, "typename"):
            word = str(BASIC[t.typename])
        elif hasattr(t, "namespaces"):
            word = layout_of(get_message("/".join(t.namespaces + [t.name])), depth + 1)
        else:
            word = "17" if "WString" in type(t).__name__ else "16"
        out += f + ":" + word + ("<%d" % bound if bound else "") + size + ";"
    return out + "}"


def layout(ty):
    if ty not in layouts:
        try:
            h = 1469598103934665603
            for c in layout_of(get_message(ty)).encode():
                h = (h ^ c) * 1099511628211 % (1 << 64)
            layouts[ty] = "%016x" % h
        except Exception:
            return ""  # not kept: made-up names must not fill the memory
    return layouts[ty]

theirs, said = [], None  # the robot's, and what was last told
conflicts = set()
remote = {}   # the robot's report of what its side of the link does
problems = set()
counts = {"late": 0, "thinned": 0, "unpublished": 0, "rx": 0, "rtt": None, "peer": False,
          "done": 0, "gaps": 0, "doubled": 0}  # done: published here, LabLink's own tests left out
age, handled, told_ack = Age(), 0, [0, 0.0]  # handled: bytes of messages
next_id = 0


def note(where, what):
    """Remember it for the report; the other end cannot make this grow."""
    if len(where) < 50:
        where.add(what)


former = collections.OrderedDict()  # publisher -> (last number accounted for, when)
tries = {}  # name -> scans for which its withdrawal has waited


def before(w):
    """The last number of this publisher that an earlier subscription
    accounts for, if there was one a moment ago."""
    for l, gone, _, _ in reversed(closing):
        if gone and w in l.streams and l.streams[w].top is not None:
            l.streams[w].handed = True
            return l.streams[w].top
    was = former.pop(w, None)
    return was[0] if was and clock() - was[1] < 60 else None


def ordinary(name):
    """What a robot's nodes publish for others, and nothing that goes the
    other way."""
    return (name not in SEND and name not in ("/rosout", "/parameter_events")
            and not any(p.startswith("_") for p in name.split("/")))


def carried(name, to_robot):
    m = PROBE.match(name)
    if m:
        return m.group(1) == ("to_robot" if to_robot else "to_here")
    return name in SEND if to_robot else ordinary(name)


def publishers(name):
    """Publishers of `name`, or None while another relay publishes it too:
    then its messages may come from another robot, and a subscription cannot
    tell them apart."""
    infos = node.get_publishers_info_by_topic(name)
    if any(i.node_name.startswith("_lablink_relay_") for i in infos):
        conflicts.add(name)
        return None
    conflicts.discard(name)
    return infos


def deep(ty, latched):
    """A latched topic keeps what it had: whoever comes later gets it all."""
    return 10 if latched else DEPTH_BIG if any(b in ty for b in BIG) else DEPTH


def qos(be, tl, depth, everything=False):
    return QoSProfile(
        depth=depth, history=HistoryPolicy.KEEP_ALL if everything else HistoryPolicy.KEEP_LAST,
        reliability=ReliabilityPolicy.BEST_EFFORT if be else ReliabilityPolicy.RELIABLE,
        durability=DurabilityPolicy.TRANSIENT_LOCAL if tl else DurabilityPolicy.VOLATILE)


class Encoder:
    """Camera frames as JPEG, by what this machine has: OpenCV or Pillow. The
    result is what image_transport calls `<topic>/compressed`; the raw topic
    stays as it is."""

    def __init__(self):
        self.how, self.T = None, None
        if not JPEG:
            return
        try:
            import numpy
            from sensor_msgs.msg import CompressedImage, Image
            self.np, self.Image, self.T = numpy, Image, CompressedImage
            try:
                import cv2
                cv2.setNumThreads(1)
                self.cv2, self.how = cv2, "cv2"
            except ImportError:
                import PIL.Image
                self.pil, self.how = PIL.Image, "pil"
        except ImportError:
            note(problems, "no JPEG: the robot has neither python3-opencv nor python3-pil")

    def __call__(self, raw):
        m = deserialize_message(raw, self.Image)
        ch = {"bgr8": 3, "rgb8": 3, "mono8": 1}.get(m.encoding)
        if not ch or m.step < m.width * ch or len(m.data) < m.step * m.height or not m.width * m.height:
            note(problems, "no JPEG of images encoded as " + repr(m.encoding[:20]))
            return None
        a = self.np.frombuffer(m.data, self.np.uint8)[:m.step * m.height].reshape(m.height, m.step)[:, :m.width * ch]
        a = a.reshape(m.height, m.width, ch) if ch == 3 else a
        if ch == 3 and (m.encoding == "bgr8") != (self.how == "cv2"):
            a = a[:, :, ::-1]
        if self.how == "cv2":
            data = self.cv2.imencode(".jpg", a, [self.cv2.IMWRITE_JPEG_QUALITY, 80])[1].tobytes()
        else:
            import io
            f = io.BytesIO()
            self.pil.fromarray(self.np.ascontiguousarray(a)).save(f, "JPEG", quality=80)
            data = f.getvalue()
        out = self.T(header=m.header, format=m.encoding + "; jpeg compressed " + ("bgr8" if ch == 3 else ""))
        out.data = data
        return serialize_message(out)


encode = Encoder()


def ends(infos):
    """The QoS all these publishers can serve."""
    return (any(i.qos_profile.reliability == ReliabilityPolicy.BEST_EFFORT for i in infos),
            all(i.qos_profile.durability == DurabilityPolicy.TRANSIENT_LOCAL for i in infos))


def scan():
    """Offer new topics, withdraw the ones nobody publishes any more."""
    global next_id
    now = {}
    for name, types in node.get_topic_names_and_types():
        if carried(name, HERE) and NAME.match(name) and len(types) == 1 and TYPE.match(types[0]):
            now[name] = types[0]
    made = {}
    for name in JPEG:
        if now.get(name) == "sensor_msgs/msg/Image" and encode.how and name + "/compressed" not in now:
            made[name + "/compressed"] = name
    now.update({n: "sensor_msgs/msg/CompressedImage" for n in made})
    for name in list(offers):
        infos = publishers(offers[name][4])
        if offers[name][0] in ledgers and infos and not wire and not NO_COUNT:
            ledgers[offers[name][0]].known(infos, gap())
        if (name not in now or not infos) and dazed() and name not in conflicts:
            continue
        # Who publishes now offers something else than was passed on: a node
        # with less has joined, or one was started anew with other settings.
        less = bool(infos) and ends(infos) != offers[name][2]
        if name not in now or made.get(name, name) != offers[name][4] or not infos or less:
            # Its last message may still be on the way; but do not wait for
            # ever on a topic that always has one.
            tries[name] = tries.get(name, 0) + 1
            if tx.waiting(offers[name][0]) and not (less and tries[name] > 3):
                continue
            if less and offers[name][3]:
                closed["unsure"] += 1  # what the new one has sent until now
            o = offers.pop(name)
            tries.pop(name, None)
            if o[3]:
                node.destroy_subscription(o[3])
                close(o[0], True)
            tx.forget(o[0], True)
            tx.ordered(GONE, struct.pack("<I", o[0]), o[0])
    for name, ty in now.items():
        if name in offers or len(offers) >= MAX_TOPICS:
            continue
        infos = publishers(made.get(name, name))
        if not infos:
            continue
        try:
            get_message(ty)
        except Exception:
            note(skipped, ty)
            continue
        be, tl = ends(infos)
        next_id += 1
        offers[name] = [next_id, ty, (be, tl), None, made.get(name, name)]
        tx.ordered(OFFER, json.dumps([next_id, name, ty, be, tl, layout(ty)]).encode())


NO_CALLS = "services and actions need the compiled relay at both ends, which does not run here; nothing named with --call is carried"
BUSY = "messages were lost before LabLink could read them: that computer is too busy at times, or its own network loses them"
busy = [-1e9, 0]  # when that was last seen, and how many by then
PARTS = ("lost", "unsure", "delayed", "reordered", "doubled")
CARRY = PARTS + ("unmatched",)


def tally(k):
    v = lambda l: l.open() if k == "open" else getattr(l, k)
    return closed[k] + sum(v(l) for l in list(ledgers.values()) + [c[0] for c in closing] if not PROBE.match(l.name))


def close(i, gone):
    """No longer subscribed; `gone`: because nobody publishes it any more.
    Never waits: commands pass through here, too."""
    if i in ledgers and any(c[0].name == ledgers[i].name for c in closing):
        settle()  # while both are known to it
    l = ledgers.pop(i, None)
    if not l or PROBE.match(l.name):
        return
    if wire:
        for c in [c for c in closing if c[0].name == l.name]:  # twice in a moment
            closing.remove(c)
            finish(c[0], c[1], c[2])
        closing.append([l, gone, clock(), time.time()])
    else:
        if gone and not NO_COUNT:
            l.known((), gap())
        finish(l, gone, clock())


def finish(l, gone, at):
    l.end(at, gap(), gone)
    # Without packets to go by, a gap shows only when something follows it.
    l.unsure += bool(gone and not wire and l.best_effort and l.lost)
    for k in CARRY:
        closed[k] += getattr(l, k)
    if wire:
        wire.names = {l.name for l in ledgers.values()} | {c[0].name for c in closing}


def gap():
    """When messages may last have been lost on this computer: from, to."""
    a, b = stalls.end - stalls.length, stalls.end
    if drops.at < b:
        return a, b
    # Dropped while it stood still, noticed a moment later.
    return (a if drops.at < b + 2 else drops.at - 1.5), drops.at


def settle():
    """Compare what the publishers numbered with what was read."""
    now = clock()
    stalls.look()
    if wire:
        by = {l.name: l for l in ledgers.values()}
        old = {c[0].name: c for c in closing}
        for l in ledgers.values():
            l.since = min(l.since, time.time())  # the clock was set back
        while wire.events:
            w, n, stamp, at, came = wire.events.popleft()
            name, reliable = wire.writers.get(w, (None, False))
            if name in old and came <= old[name][3]:
                old[name][0].wire(w, reliable, n, stamp, at)
            elif name in by and came >= by[name].since:
                by[name].wire(w, reliable, n, stamp, at)
        if wire.skipped != busy_wire[0]:  # a hole in the trace: no gap can be told from it
            closed["unsure"] += wire.skipped - busy_wire[0]
            busy_wire[0] = wire.skipped
            for l in list(ledgers.values()) + [c[0] for c in closing]:
                l.streams.clear(); l.stamps.clear(); l.waiting.clear()
        calm = now - stalls.end > SETTLE_S and now - wire.caught < 1.0
        for l in ledgers.values():
            l.settle(now, calm, gap())
        for c in closing[:]:
            if wire.caught > c[2] + 0.2 or now - c[2] > FORCE_S or wire.error:
                c[0].settle(now, False, gap())
                closing.remove(c)
                finish(c[0], c[1], c[2])
    elif not NO_COUNT:
        if stalls.longest > FAST_STALL_S:
            die("this program stood still for %.1f s; Fast DDS gives up on publishers then: starting anew" % stalls.longest)
        for l in ledgers.values():
            l.settle(now, True, gap())
    if tally("lost") > busy[1]:
        busy[0] = time.monotonic()
    busy[1] = tally("lost")


busy_wire = [0]


def uncounted():
    """Why losses before this program cannot be counted, if so."""
    if NO_COUNT:
        return NO_COUNT
    if not wire:  # seen in tests: a publisher it gave up on under load
        return "Fast DDS counts its losses itself and can miss some"
    if wire and wire.error:
        return "the DDS trace cannot be read: " + wire.error
    n = tally("unmatched")
    return "%d message(s) are not in the DDS trace" % n if n else ""


def want(i, on):
    for name, o in offers.items():
        if o[0] != i:
            continue
        if on and not o[3]:
            if PROBE.match(name):
                tx.probes.add(i)
            made, hz = o[4] != name, RATES.get(name, RATES.get(o[4]))

            # Latched means "for whoever comes later". For the robot it means
            # nothing: `ros2 topic pub` latches every command, and an old one
            # must neither be sent late nor again after a restart.
            be, tl = o[2][0], o[2][1] and not HERE
            due, depth = [0.0], deep(o[1], tl)
            # Fast DDS keeps at most 5000; it counts what it loses beyond a
            # queue, but not what the queue overwrites: none for small types.
            everything = not wire and not NO_COUNT and depth == DEPTH
            ledger = ledgers[i] = Ledger(name, 5000 if everything else depth, be)
            if not wire:
                ledger.known(publishers(o[4]), (0, -1e9))
            if wire:
                wire.names = wire.names | {name}

            def cb(raw, info=None, latched=tl):
                info = info or stamped[0]
                stamp = info.get("source_timestamp")
                age = 0.0
                if wire:
                    ledger.take(stamp)
                else:
                    ledger.queue(info.get("received_timestamp"), stamp, info.get("publication_sequence_number"), info.get("publisher_gid"))
                if stamp and not latched:
                    if HERE:
                        # Published on this computer, so by this clock. An
                        # old command is not a command, wherever it waited.
                        age = max(0.0, time.time() - stamp / 1e9)
                        if age > STALE_S:
                            with tx.cv:
                                tx.read += i not in tx.probes
                                tx.lose(i)
                            return
                if hz and not latched:
                    t = time.monotonic()
                    if t < due[0]:
                        counts["thinned"] += 1
                        return
                    due[0] = max(due[0] + 1 / hz, t)
                raw = encode(raw) if made else bytes(raw)
                if raw:  # if not, `problems` says why
                    tx.message(i, raw, latched, age, best_effort=be)
            T = encode.Image if made else get_message(o[1])
            # rclpy counts the parameters to decide what it passes.
            f = (lambda raw, info: cb(raw, info)) if INFO else (lambda raw: cb(raw))
            ev = None if wire or NO_COUNT else SubscriptionEventCallbacks(message_lost=ledger.event)
            o[3] = node.create_subscription(T, o[4], f, qos(be, tl, depth, everything), event_callbacks=ev, raw=True)
        elif not on and o[3]:
            node.destroy_subscription(o[3])
            o[3] = None
            close(i, False)
            tx.forget(i, False)


def deliver(x, raw):
    """Publish a message here. The other end may send more than the type
    declares: the firmware of a GO2 appends fields to SportModeState that the
    published definition does not have. Cyclone DDS ignores such a tail, Fast
    DDS refuses the message; decoding and encoding it again leaves exactly
    the declared fields. Only towards this computer: a robot must refuse a
    command its definition does not fit, not guess. A message that cannot be
    published is counted and must not end the relay."""
    if len(raw) < 4:
        # Every serialized message has a header of four bytes. Cyclone DDS
        # does not refuse one without it, it crashes.
        return missed(x)
    for again in (x[3], True) if HERE else (False,):
        try:
            x[1].publish(serialize_message(deserialize_message(raw, x[4])) if again else raw)
            x[3] = again
            if x[2] and not x[5] and dazed() and not x[1].get_subscription_count():
                break  # wanted, but whoever wants it is not found yet: lost
            counts["rx"] += 1
            counts["done"] += not PROBE.match(x[0])
            return
        except Exception:
            if not rclpy.ok():
                raise
    missed(x)


def missed(x):
    counts["unpublished"] += not PROBE.match(x[0])


def acknowledge():
    now = time.monotonic()
    if handled != told_ack[0] and (handled - told_ack[0] > 65536 or now - told_ack[1] > 0.02):
        told_ack[:] = handled, now
        tx.put(ACK, struct.pack("<QQQ", handled, counts["done"], counts["unpublished"]))


def decompress_bounded(data):
    d = zlib.decompressobj()
    out = d.decompress(data, MAX_FRAME + 1)
    if len(out) > MAX_FRAME or d.unconsumed_tail:
        die("oversized compressed frame")
    return out


leaving = collections.deque()  # publishers of topics that are gone: (until when, publisher)
runtime = [None]  # the program at the other end, as it says itself
chunks = {}  # msg_id -> [bytearray, expected_len, compressed]


def handle_data(b):
    global handled
    i, stamp, n = HEAD.unpack_from(b)
    x, late = imports.get(i), age.late(stamp)
    # A big message is not late because it takes a while to pass.
    extra = min(5.0, len(b) * 8 / max(number("rate_bps"), 1e6)) if HERE and len(b) > 65536 else 0.0
    if x and n <= x[6]:
        # It was here before. Never twice, least of all a command.
        counts["doubled"] += 1
        missed(x)
        x = None
    elif x:
        counts["gaps"] += (n - x[6] - 1) * (not PROBE.match(x[0]))
        x[6] = n
    if x and (x[5] and HERE or late < STALE_S + extra):
        deliver(x, b[HEAD.size:])
    elif x:
        counts["late"] += 1
        missed(x)  # an old command is not a command
    handled += len(b)
    acknowledge()


def handle():
    global handled
    while inbox:
        kind, b = inbox.popleft()
        inbox_out[0] += len(b)
        if kind == HELLO:
            counts["peer"] = True
            try:
                h = json.loads(b)
                if isinstance(h, dict) and isinstance(h.get("runtime"), str):
                    runtime[0] = h["runtime"][:40]
                if isinstance(h, dict) and isinstance(h.get("caps"), list):
                    with tx.cv:
                        tx.peer_caps = {str(c) for c in h["caps"] if isinstance(c, str)}
            except Exception:
                pass
        elif kind == PING:
            age.late(struct.unpack("<d", b)[0])
            tx.put(PONG, b)
        elif kind == PONG:
            counts["rtt"] = int((clock() - struct.unpack("<d", b)[0]) * 1000)
        elif kind == ACK:
            tx.ack(*struct.unpack("<QQQ", b))
        elif kind == OFFER:
            i, name, ty, be, tl, *more = json.loads(b)
            # The other machine's names are only names: checked like input.
            ok = (isinstance(name, str) and isinstance(ty, str) and NAME.match(name)
                  and TYPE.match(ty) and len(imports) < MAX_TOPICS and int(i) not in imports
                  and all(x[0] != name for x in imports.values())
                  and carried(name, not HERE))
            if not ok:
                continue
            if more and more[0] and layout(ty) and more[0] != layout(ty):
                note(differs, ty)
                continue
            try:
                T = get_message(ty)
                p = node.create_publisher(T, name, qos(be, tl, 10))
            except Exception:
                note(skipped, ty)
                continue
            imports[int(i)] = [name, p, False, False, T, tl, 0, be]
        elif kind == MISSING and HERE:
            theirs[:] = [t for t in json.loads(b) if isinstance(t, str) and TYPE.match(t)][:10]
        elif kind == LOAD and HERE:
            r = json.loads(b)  # only what is known, and never more of it
            r = r if isinstance(r, dict) else {}
            for k in ("rate_bps", "full", "dropped", "dropped_by", "traffic_bps", "unpublished", "thinned", "problems",
                      "unwanted", "uncounted", "open", "differs") + PARTS:
                remote[k] = r.get(k, 0)
        elif kind == GONE:
            x = imports.pop(struct.unpack("<I", b)[0], None)
            if x:
                # Destroyed, it would take with it what its subscribers have
                # not read yet, its last message above all.
                leaving.append((time.monotonic() + 3.0, x[1]))
        elif kind in (WANT, UNWANT):
            want(struct.unpack("<I", b)[0], kind == WANT)
        elif kind == DATA:
            handle_data(b)
        elif kind == DATA_Z:
            try:
                handle_data(decompress_bounded(b))
            except Exception:
                pass
        elif kind == CHUNK:
            if len(b) < 9:
                continue
            mid, flags, total = struct.unpack_from("<IBI", b)
            if total > MAX_FRAME:
                die("oversized frame")
            if flags & 1:
                if len(chunks) > 16:
                    chunks.clear()
                chunks[mid] = [bytearray(), total, bool(flags & 4)]
            c = chunks.get(mid)
            if not c:
                continue
            c[0].extend(b[9:])
            if len(c[0]) > c[1]:
                del chunks[mid]
                continue
            if flags & 2:
                del chunks[mid]
                if len(c[0]) == c[1]:
                    raw_b = bytes(c[0])
                    if c[2]:
                        try:
                            raw_b = decompress_bounded(raw_b)
                        except Exception:
                            continue
                    handle_data(raw_b)


def demand():
    for i, x in imports.items():
        w = x[1].get_subscription_count() > 0
        if w != x[2] and (w or not dazed()):
            x[2] = w
            tx.put(WANT if w else UNWANT, struct.pack("<I", i))
            if x[5] and not w:
                # From here on this end hears nothing new. What it kept for
                # whoever comes later would be an old map; the robot's end
                # asks for the current one then.
                old, x[1] = x[1], node.create_publisher(x[4], x[0], qos(x[7], True, 10))
                node.destroy_publisher(old)


def whole(v):
    """A number from the other end: it may send anything."""
    return int(v) if isinstance(v, (int, float)) and 0 <= v < 1 << 53 else 0


def named(d):
    return {k: whole(v) for k, v in d.items() if NAME.match(k)} if isinstance(d, dict) else {}


def number(k):
    return whole(remote.get(k))


def stats():
    # Both directions together, but for what is said about commands: those
    # are the messages from here to the robot.
    link = max(number("dropped"), counts["gaps"] - number("unwanted"))
    before = tally("lost")
    sys.stderr.write("\n@@relay " + json.dumps({
        "runtime": "python", "robot_runtime": runtime[0],
        "up": counts["peer"], "rtt_ms": counts["rtt"], "topics": len(imports),
        "active": sum(1 for x in imports.values() if x[2]),
        "messages_in": counts["rx"], "messages_out": tx.messages,
        "bytes_in": rx_bytes[0], "bytes_out": tx.bytes,
        "delivered": counts["done"] + tx.confirmed,
        "dropped": tx.lost + tx.refused + before + counts["unpublished"] + link + number("lost"),
        "lost_before": before + number("lost"), "lost_link": tx.lost + link, "lost_late": counts["late"],
        "delayed": tally("delayed") + number("delayed"), "reordered": tally("reordered") + number("reordered"),
        "duplicates": counts["doubled"] + tally("doubled") + number("doubled"),
        "unknown": tally("unsure") + number("unsure"),
        # Nothing meant for the robot is ever thinned; what did not get there
        # (too late, too much, not of its type) is told apart.
        "commands_read": tx.read, "commands_confirmed": tx.confirmed,
        "commands_lost": tx.lost + tx.refused + before,
        "commands_pending": max(0, tx.read - tx.lost - tx.confirmed - tx.refused),
        "commands_unknown": tally("unsure"),
        "uncounted": [w + x[:200] for w, x in (("here: ", uncounted()), ("robot: ", str(remote.get("uncounted") or ""))) if x],
        "open": tally("open") + number("open"),
        "silent_ms": int((time.monotonic() - last_rx[0]) * 1000),
        "rate_bps": number("rate_bps"), "link_full": bool(remote.get("full")) or counts["late"] > was_late[0],
        "thinned": number("thinned"), "unsupported": ([NO_CALLS] if C.get("call") else []) + ([str(x)[:200] for x in p[:3] if x != NO_CALLS] if isinstance(p := remote.get("problems"), list) else []),
        "dropped_by": named(remote.get("dropped_by")), "traffic_bps": named(remote.get("traffic_bps")),
        "services": 0,
        "different_types": sorted(differs | {t for t in (remote.get("differs") or [] if isinstance(remote.get("differs"), list) else []) if isinstance(t, str) and TYPE.match(t)})[:10],
        "missing_types": sorted(skipped)[:10], "missing_on_robot": theirs,
        "conflicts": sorted(conflicts)[:10]}) + "\n")
    sys.stderr.flush()


def orderly():
    global node, ex, gc
    for x in list(imports.values()) + [[None, p] for _, p in leaving]:
        node.destroy_publisher(x[1])
    for o in offers.values():
        if o[3]:
            node.destroy_subscription(o[3])
    ex.remove_node(node)
    node.destroy_node()
    ex.shutdown(0)
    rclpy.shutdown()


finale[0] = orderly
gc = node.create_guard_condition(handle)
tx.start()
stalls.start()
tx.put(HELLO, b'{"caps":["chunk","z"],"runtime":"python"}')
threading.Thread(target=reader, args=(gc.trigger,), daemon=True).start()
was_late = [0]
if HERE:
    last_words[0] = lambda: counts["peer"] and stats()
t_scan = t_beat = t_want = t_stat = t_load = t_count = 0.0
told = False
while True:
    try:
        ex.spin_once(timeout_sec=0.05)
        if ended:
            leave(ended[0])
        now = time.monotonic()
        while leaving and (now > leaving[0][0] or len(leaving) > MAX_TOPICS):
            node.destroy_publisher(leaving.popleft()[1])
        acknowledge()
        if C.get("parent") and os.getppid() != C["parent"]:
            die("LabLink ended")
        if now - last_rx[0] > DEAD_S:
            die("no sign of the other end for %d s" % DEAD_S)
        if now - t_beat >= BEAT_S:
            t_beat = now
            tx.put(PING, struct.pack("<d", clock()))
        if now - t_scan >= 0.25:
            t_scan = now
            scan()
        if now - t_count >= 0.5:
            t_count = now
            drops.look()
            settle()
        if now - t_want >= 0.1:
            t_want = now
            demand()
            if not HERE and said != sorted(skipped)[:10]:
                said = sorted(skipped)[:10]
                tx.put(MISSING, json.dumps(said).encode())
        if not HERE and now - t_load >= 2.0:
            t_load = now
            names = {o[0]: n[:200] for n, o in offers.items()}
            tx.put(LOAD, json.dumps(dict(tx.load(names), unpublished=counts["unpublished"], differs=sorted(differs)[:10], thinned=counts["thinned"], unwanted=tx.unwanted,
                                         uncounted=uncounted()[:200], open=tally("open"), **{k: tally(k) for k in PARTS},
                                         problems=([BUSY] if now - busy[0] < 60 else []) + sorted(problems)[:2])).encode())
        if HERE and (now - t_stat >= 5.0 or (counts["peer"], len(skipped), len(theirs), remote.get("full")) != told):
            t_stat, told = now, (counts["peer"], len(skipped), len(theirs), remote.get("full"))
            stats()
            was_late[0] = counts["late"]
    except KeyboardInterrupt:
        die("stopped", 0)
    except Exception as e:
        if not rclpy.ok():
            die("stopped by a signal")
        die(type(e).__name__ + ": " + str(e)[:300])
