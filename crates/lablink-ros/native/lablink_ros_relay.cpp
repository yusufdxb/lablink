// LabLink native C++ ROS 2 relay (rclcpp GenericSubscription / GenericPublisher).
// Wire-compatible with py/relay.py (@@LLRELAY1, HELLO caps ["chunk","z"],
// OFFER/GONE/WANT/UNWANT/DATA/PING/PONG/ACK/CHUNK/DATA_Z).
//
// Zero Python runtime, zero GIL, zero deserialization on the hot path.
// Implements QoS-aware best-effort freshness (drop-oldest for bulk streams),
// priority scheduling for small state/command frames, 32 kB chunked
// interleaving, adaptive 4 kB-sampled zlib level-1 compression with bounded
// decompression, command expiry, latched preservation, and conflict detection.

#include <rclcpp/rclcpp.hpp>
#include <rclcpp/generic_publisher.hpp>
#include <rclcpp/generic_subscription.hpp>
#include <rclcpp/serialized_message.hpp>
#include <rclcpp/typesupport_helpers.hpp>
#include <rclcpp/version.h>
#include <rcl/client.h>
#include <rcl/graph.h>
#include <rcl/service.h>
#include <rmw/rmw.h>
#include <rosidl_typesupport_introspection_cpp/field_types.hpp>
#include <rosidl_typesupport_introspection_cpp/identifier.hpp>
#include <rosidl_typesupport_introspection_cpp/message_introspection.hpp>

#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <zlib.h>
#include <unistd.h>
#include <time.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr const char* MAGIC = "\n@@LLRELAY1\n";
constexpr size_t MAGIC_LEN = 12;
constexpr size_t MAX_FRAME = 32 * 1024 * 1024;
constexpr size_t MAX_QUEUE = 8 * 1024 * 1024;
constexpr size_t MIN_WINDOW = 32 * 1024;
constexpr size_t INIT_WINDOW = 128 * 1024;
constexpr size_t MAX_WINDOW = 16 * 1024 * 1024;
constexpr size_t SMALL_FRAME = 4096;
constexpr size_t CHUNK_SIZE = 16384;
constexpr size_t Z_MIN_BYTES = 16384;
constexpr size_t MAX_CONTROL = 1024 * 1024;
constexpr size_t MAX_INBOX = 64 * 1024 * 1024;
constexpr size_t MAX_CHUNK_RESERVE = 256 * 1024;
constexpr size_t MAX_TOPICS = 300;
constexpr size_t MAX_SERVICES = 60;       // each is asked in every turn
constexpr size_t MAX_CALLS = 1000;        // not answered yet
constexpr size_t MAX_SVC_QUEUE = 40 * 1024 * 1024;
constexpr double QUEUE_S = 0.5;
constexpr double LAG_S = 0.04;
constexpr double STALE_S = 1.0;
// DDS keeps this many messages of a topic for us while this program has no
// CPU: half a second at 500 Hz. Fewer of the big types, they fill memory.
constexpr size_t DEPTH = 250, DEPTH_BIG = 30;
constexpr double STALL_S = 0.15;   // stood still: what DDS dropped then may be unknown
constexpr double SETTLE_S = 2.0;
constexpr double JOIN_S = 1.0;     // by then a subscription is known to the publishers there were
constexpr double LINGER_S = 3.0;
constexpr double GRACE_S = 15.0;   // after a long stall DDS has to find everybody again

enum FrameKind : uint8_t {
  HELLO = 1,
  OFFER = 2,
  GONE = 3,
  WANT = 4,
  UNWANT = 5,
  DATA = 6,
  PING = 7,
  PONG = 8,
  MISSING = 9,
  ACK = 10,
  LOAD = 11,
  CHUNK = 12,
  DATA_Z = 13,
  SVC_OFFER = 14,  // robot: [id, name, type, layout, node]
  SVC_GONE = 15,
  SVC_PART = 16,   // a piece of a SVC_CALL or SVC_REPLY
  SVC_DONE = 17,   // robot: a call was handed to its server, or refused
  SVC_CALL = 18,
  SVC_REPLY = 19,
};

#pragma pack(push, 1)
struct DataHead {
  uint32_t id;
  double ts;
  uint64_t seq;
};
struct ChunkHead {
  uint32_t mid;
  uint8_t flags;
  uint32_t total;
};
#pragma pack(pop)
#pragma pack(push, 1)
struct PartHead {
  uint32_t mid;
  uint8_t kind, last;
  uint32_t total;
};
struct CallHead {
  uint32_t id;
  double ts;
  uint64_t call;
};
struct DoneHead {
  uint64_t call;
  uint8_t ok;
};
#pragma pack(pop)
static_assert(sizeof(DataHead) == 20, "DataHead must be 20 bytes");
static_assert(sizeof(ChunkHead) == 9, "ChunkHead must be 9 bytes");

// macOS has no CLOCK_BOOTTIME: its monotonic clock goes on during sleep.
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME CLOCK_MONOTONIC
#endif

double boot_clock() {
  struct timespec ts {};
  clock_gettime(CLOCK_BOOTTIME, &ts);
  return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

double mono_clock() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

int g_out_fd = -1;

std::string json_escape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    if (c == '"') out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c < 0x20) out += ' ';
    else out.push_back(static_cast<char>(c));
  }
  return out;
}

// The thread that owns the counts prints them a last time before it ends:
// without that, what was lost at the end would go unsaid.
std::mutex g_end_mu;
std::string g_end_why;
int g_end_code = -1;
std::thread::id g_main;
std::function<void()> g_last_words;
/// Takes DDS down in order. Without that its shared memory, 64 MB, stays
/// behind for every relay that ends.
std::function<void()> g_close;

[[noreturn]] void end_now(const std::string& why, int code) {
  std::fprintf(stderr, "\n@@relay-end \"%s\"\n", json_escape(why).c_str());
  std::fflush(stderr);
  if (std::this_thread::get_id() == g_main && g_close) {
    auto close = std::move(g_close);
    g_close = nullptr;
    // DDS may take its time, or for ever.
    std::thread([code] {
      std::this_thread::sleep_for(std::chrono::milliseconds(1500));
      _exit(code);
    }).detach();
    try {
      close();
    } catch (...) {
    }
  }
  _exit(code);
}

/// The memory of a relay that was killed. Fast DDS holds a lock on
/// NAME_el while a segment is in use; only what nobody holds, of this user
/// and of the size only a relay has, is removed.
void sweep_memory() {
  DIR* d = opendir("/dev/shm");
  if (!d) return;
  while (const dirent* e = readdir(d)) {
    std::string n = e->d_name;
    size_t p = n.rfind("fastrtps_", 0) == 0 ? 9 : n.rfind("fastdds_", 0) == 0 ? 8 : 0;
    if (!p || n.size() != p + 16 || n.find_first_not_of("0123456789abcdef", p) != std::string::npos) continue;
    std::string f = "/dev/shm/" + n;
    struct stat st {};
    if (lstat(f.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_size < (64 << 20) || st.st_size > (72 << 20)) continue;
    int fd = open((f + "_el").c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) continue;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
      unlink(f.c_str());
      unlink((f + "_el").c_str());
    }
    ::close(fd);
  }
  closedir(d);
}

[[noreturn]] void die(const std::string& why, int code = 3) {
  if (std::this_thread::get_id() == g_main || g_main == std::thread::id()) {
    auto f = std::move(g_last_words);
    g_last_words = nullptr;
    if (f) f();
    end_now(why, code);
  }
  {
    std::lock_guard<std::mutex> lk(g_end_mu);
    if (g_end_code < 0) {
      g_end_why = why;
      g_end_code = code;
    }
  }
  std::this_thread::sleep_for(std::chrono::seconds(2));
  end_now(why, code);
}

void end_if_asked() {
  std::string why;
  int code = -1;
  {
    std::lock_guard<std::mutex> lk(g_end_mu);
    why = g_end_why;
    code = g_end_code;
  }
  if (code >= 0) die(why, code);
}

void write_all(const void* data, size_t len) {
  const auto* p = static_cast<const uint8_t*>(data);
  while (len > 0) {
    ssize_t n = ::write(g_out_fd, p, len);
    if (n <= 0) die("the other end closed the session");
    p += n;
    len -= static_cast<size_t>(n);
  }
}

void read_exact(void* dst, size_t len, std::atomic<double>& last_rx) {
  auto* p = static_cast<uint8_t*>(dst);
  while (len > 0) {
    ssize_t n = ::read(STDIN_FILENO, p, std::min<size_t>(len, 1 << 20));
    if (n <= 0) die("the other end closed the session");
    last_rx.store(mono_clock(), std::memory_order_relaxed);
    p += n;
    len -= static_cast<size_t>(n);
  }
}

bool zlib_compress_fast(const uint8_t* src, size_t src_len, std::vector<uint8_t>& dst) {
  uLongf bound = compressBound(static_cast<uLong>(src_len));
  dst.resize(bound);
  int rc = compress2(dst.data(), &bound, src, static_cast<uLong>(src_len), 1);
  if (rc != Z_OK) return false;
  dst.resize(bound);
  return true;
}

bool zlib_decompress_bounded(const uint8_t* src, size_t src_len, std::vector<uint8_t>& dst) {
  z_stream zs {};
  if (inflateInit(&zs) != Z_OK) return false;
  zs.next_in = const_cast<Bytef*>(src);
  zs.avail_in = static_cast<uInt>(src_len);
  dst.clear();
  uint8_t buf[32768];
  int rc = Z_OK;
  while (rc == Z_OK) {
    zs.next_out = buf;
    zs.avail_out = sizeof(buf);
    rc = inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      inflateEnd(&zs);
      return false;
    }
    size_t got = sizeof(buf) - zs.avail_out;
    if (dst.size() + got > MAX_FRAME) {
      inflateEnd(&zs);
      die("oversized compressed frame");
    }
    dst.insert(dst.end(), buf, buf + got);
  }
  inflateEnd(&zs);
  return rc == Z_STREAM_END;
}

// JSON from the other end is input like any other: bounded, and anything
// that is not what it should be counts as missing.
struct Json {
  enum Kind { NUL, BOOL, NUM, STR, ARR, OBJ } kind = NUL;
  double num = 0.0;
  std::string str;
  std::vector<Json> arr;
  std::vector<std::pair<std::string, Json>> obj;

  const Json& at(const std::string& k) const {
    static const Json none;
    for (const auto& kv : obj) {
      if (kv.first == k) return kv.second;
    }
    return none;
  }
  bool truth() const { return (kind == BOOL || kind == NUM) && num != 0.0; }
  /// A count from the other end: it may send anything.
  uint64_t whole() const {
    return kind == NUM && num >= 0.0 && num < 9007199254740992.0 ? static_cast<uint64_t>(num) : 0;
  }
  std::unordered_set<std::string> strings() const {
    std::unordered_set<std::string> out;
    for (const auto& x : arr) {
      if (x.kind == STR) out.insert(x.str);
    }
    return out;
  }
};

class JsonParser {
 public:
  static bool parse(const std::string& s, Json& out) {
    JsonParser p(s);
    if (!p.value(out, 0)) return false;
    p.ws();
    return p.i_ == s.size();
  }

 private:
  explicit JsonParser(const std::string& s) : s_(s) {}
  void ws() {
    while (i_ < s_.size() && std::strchr(" \t\r\n", s_[i_]) && s_[i_]) i_++;
  }
  bool eat(char c) {
    ws();
    if (i_ < s_.size() && s_[i_] == c) {
      i_++;
      return true;
    }
    return false;
  }
  bool word(const char* w) {
    size_t n = std::strlen(w);
    if (s_.compare(i_, n, w) != 0) return false;
    i_ += n;
    return true;
  }
  bool string(std::string& out) {
    if (!eat('"')) return false;
    out.clear();
    while (i_ < s_.size() && s_[i_] != '"') {
      char c = s_[i_++];
      if (c != '\\') {
        out.push_back(c);
        continue;
      }
      if (i_ >= s_.size()) return false;
      char e = s_[i_++];
      if (e == 'u') {
        if (i_ + 4 > s_.size()) return false;
        char* end = nullptr;
        std::string h = s_.substr(i_, 4);
        unsigned long v = std::strtoul(h.c_str(), &end, 16);
        if (*end) return false;
        i_ += 4;
        if (v < 0x80) out.push_back(static_cast<char>(v));
        else out += "?";
      } else if (e == 'n') out.push_back('\n');
      else if (e == 't') out.push_back('\t');
      else if (e == 'r') out.push_back('\r');
      else if (e == 'b' || e == 'f') out.push_back(' ');
      else out.push_back(e);
    }
    return i_ < s_.size() && s_[i_++] == '"';
  }
  bool value(Json& v, int depth) {
    if (depth > 6) return false;
    ws();
    if (i_ >= s_.size()) return false;
    char c = s_[i_];
    if (c == '"') {
      v.kind = Json::STR;
      return string(v.str);
    }
    if (c == '{') {
      v.kind = Json::OBJ;
      i_++;
      if (eat('}')) return true;
      do {
        std::pair<std::string, Json> kv;
        if (!string(kv.first) || !eat(':') || !value(kv.second, depth + 1)) return false;
        v.obj.push_back(std::move(kv));
      } while (eat(','));
      return eat('}');
    }
    if (c == '[') {
      v.kind = Json::ARR;
      i_++;
      if (eat(']')) return true;
      do {
        v.arr.emplace_back();
        if (!value(v.arr.back(), depth + 1)) return false;
      } while (eat(','));
      return eat(']');
    }
    if (word("null")) return true;
    if (word("true") || word("false")) {
      v.kind = Json::BOOL;
      v.num = c == 't';
      return true;
    }
    if (c != '-' && (c < '0' || c > '9')) return false;
    char* end = nullptr;
    v.kind = Json::NUM;
    v.num = std::strtod(s_.c_str() + i_, &end);
    i_ = static_cast<size_t>(end - s_.c_str());
    return true;
  }
  const std::string& s_;
  size_t i_ = 0;
};

std::string json_str(const std::string& s) { return "\"" + json_escape(s) + "\""; }

/// /a/b_1: what the other machine calls a topic is only a name.
bool valid_name(const std::string& n) {
  if (n.empty() || n.size() > 256 || n[0] != '/' || n.back() == '/') return false;
  bool start = false;
  for (char c : n) {
    if (c == '/') {
      if (start) return false;
      start = true;
      continue;
    }
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    if (!(alpha || (!start && c >= '0' && c <= '9'))) return false;
    start = false;
  }
  return true;
}

/// package/msg/Type
bool valid_type(const std::string& t) {
  auto a = t.find("/msg/");
  size_t skip = 5;
  if (a == std::string::npos) {
    // What an action tells while it runs is a message, too.
    const std::string end = "_FeedbackMessage";
    a = t.find("/action/");
    skip = 8;
    if (t.size() < end.size() || t.compare(t.size() - end.size(), end.size(), end) != 0) return false;
  }
  if (a == std::string::npos || a == 0 || a + skip >= t.size() || t.size() > 256) return false;
  auto word = [](const std::string& w) {
    if (!std::isalpha(static_cast<unsigned char>(w[0]))) return false;
    return std::all_of(w.begin(), w.end(),
                       [](unsigned char c) { return std::isalnum(c) || c == '_'; });
  };
  return word(t.substr(0, a)) && word(t.substr(a + skip));
}

/// The big ones: the same words as in relay.py.
bool big_type(const std::string& t) {
  for (const char* w : {"Image", "PointCloud", "Grid", "Costmap", "Map", "Mesh", "Octomap", "Marker", "Depth", "Tensor"}) {
    if (t.find(w) != std::string::npos) return true;
  }
  return false;
}

/// When this program last stood still, and for how long. DDS drops what it
/// cannot store meanwhile and does not always say so.
struct Stalls {
  double beat = boot_clock(), end = -1e9, slept = -1e9;
  uint64_t count = 0;
  void look() {
    double now = boot_clock();
    if (now - beat > STALL_S) {
      if (now - end > SETTLE_S) count++;
      end = now;
      if (now - beat > 1.0) slept = now;
    }
    beat = now;
  }
  bool dazed() const { return boot_clock() - slept < GRACE_S; }
};

using Guid = std::array<uint8_t, 16>;

/// Cyclone DDS neither numbers the messages it hands over nor says what it
/// lost of a best-effort publisher: most of a camera's images can be gone
/// without a word. Every packet names its writer, its number and its time,
/// though, and this process receives them itself: recvmsg() below passes on
/// what the headers say. Nothing is changed or delayed, and only programs
/// that run on this machine as this user are seen, by their own DDS traffic
/// to this process.
struct Wire {
  struct Seen {
    Guid writer;
    uint64_t n;
    int64_t stamp;  // 0: not said in this packet
    double at;
  };
  std::atomic<bool> on {false};
  std::mutex mu;
  std::deque<Seen> seen;
  bool overflow = false;

  static uint32_t u32(const uint8_t* p, bool little) {
    return little ? static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 24
                  : static_cast<uint32_t>(p[3]) | static_cast<uint32_t>(p[2]) << 8 | static_cast<uint32_t>(p[1]) << 16 | static_cast<uint32_t>(p[0]) << 24;
  }

  /// One datagram: an RTPS header and submessages (DDSI-RTPS 2.2, 9.4).
  void packet(const uint8_t* p, size_t n) {
    if (n < 20 || std::memcmp(p, "RTPS", 4) != 0) return;
    int64_t stamp = 0;
    for (size_t i = 20; i + 4 <= n;) {
      uint8_t id = p[i], flags = p[i + 1];
      bool le = flags & 1;
      size_t len = le ? static_cast<size_t>(p[i + 2]) | static_cast<size_t>(p[i + 3]) << 8 : static_cast<size_t>(p[i + 3]) | static_cast<size_t>(p[i + 2]) << 8;
      const uint8_t* b = p + i + 4;
      size_t left = n - i - 4;
      if (id == 0x09) {  // INFO_TS
        stamp = 0;
        if (!(flags & 2) && left >= 8) {
          stamp = static_cast<int64_t>(u32(b, le)) * 1000000000 +
                  static_cast<int64_t>((static_cast<uint64_t>(u32(b + 4, le)) * 1000000000) >> 32);
        }
      } else if ((id == 0x15 || id == 0x16) && left >= 20 && (b[11] & 0xC0) == 0) {  // DATA, DATA_FRAG of an application
        Seen s {};
        std::memcpy(s.writer.data(), p + 8, 12);
        std::memcpy(s.writer.data() + 12, b + 8, 4);
        s.n = static_cast<uint64_t>(u32(b + 12, le)) << 32 | u32(b + 16, le);
        s.stamp = stamp;
        s.at = boot_clock();
        std::lock_guard<std::mutex> lk(mu);
        // The pieces of a big message follow each other.
        if (seen.empty() || seen.back().n != s.n || seen.back().writer != s.writer) {
          if (seen.size() < 100000) seen.push_back(s);
          else overflow = true;
        } else if (!seen.back().stamp) {
          seen.back().stamp = stamp;
        }
      }
      if (len == 0) break;  // the last one may leave its length out
      i += 4 + len;
    }
  }
};
Wire g_wire;

/// What became of the messages published on one topic before this program
/// read them, by the numbers each publisher gives them. Counting starts with
/// the first message read from a publisher.
struct Ledger {
  /// Cyclone DDS: the numbers of one writer, from its packets.
  /// DDS sends by multicast where several listen, so packets arrive that were
  /// never meant for this subscription: from before it was known to the
  /// writer. Until the first message arrives, or a second has passed, a
  /// number that was seen says nothing.
  struct Stream {
    double since = 0.0;                           // both know of each other from about then
    bool joined = false, late = false;            // late: the writer came after the subscription
    std::set<uint64_t> early;
    uint64_t top = 0;
    std::map<uint64_t, double> missing;           // number -> when it became known
    std::unordered_set<uint64_t> given_up;        // counted as lost
    std::map<int64_t, uint64_t> stamps;           // time of publication -> number
  };
  std::map<Guid, Stream> streams;
  uint64_t unmatched = 0;
  static constexpr double PATIENCE_S = 1.5;       // for a repetition

  /// This writer belongs to the topic. `late`: since after the subscription.
  void writer(const Guid& w, bool late) {
    auto& x = streams[w];
    x.since = boot_clock();
    x.late = late;
  }

  void packet(const Wire::Seen& s) {
    auto& x = streams[s.writer];
    if (s.at < born) return;
    double now = boot_clock();
    if (s.stamp) {
      x.stamps[s.stamp] = s.n;
      while (x.stamps.size() > 4000) x.stamps.erase(x.stamps.begin());
    }
    if (!x.joined) {
      if (s.at - x.since < JOIN_S) {
        x.early.insert(s.n);
        return;
      }
      join(x, 0);
    }
    if (x.top == 0) x.top = s.n - 1;
    if (s.n <= x.top) return;  // a repetition
    if (s.n - x.top > 5000) {
      unsure++;
      x.top = s.n - 1;
    }
    for (uint64_t n = x.top + 1; n <= s.n; ++n) x.missing[n] = now;
    x.top = s.n;
  }

  /// From here on every number counts. `n`: of the first message that arrived.
  void join(Stream& x, uint64_t n) {
    x.joined = true;
    double now = boot_clock();
    if (n) {
      // What came before it was sent before this end was known.
      if (x.late && *x.early.begin() < n) unsure++;
      for (uint64_t i = n + 1; !x.early.empty() && i <= *x.early.rbegin(); ++i) x.missing[i] = now;
      x.top = x.early.empty() ? n : std::max(n, *x.early.rbegin());
    } else if (!x.early.empty()) {
      // Nothing arrived for so long, and this did not either.
      if (x.late) unsure++;
      x.top = *x.early.rbegin();
    }
    x.early.clear();
  }

  /// A message arrived whole.
  void arrived(int64_t stamp) {
    for (auto& kv : streams) {
      auto& x = kv.second;
      // The time is a binary fraction on the way: the last digit may differ.
      auto it = x.stamps.lower_bound(stamp - 2);
      if (it == x.stamps.end() || it->first > stamp + 2) continue;
      uint64_t n = it->second;
      if (!x.joined) {
        if (!x.early.count(n)) continue;
        join(x, n);
        return;
      }
      if (x.missing.erase(n)) return;
      if (x.given_up.erase(n)) {
        if (counted > 0) counted--;
        reordered++;
      } else {
        doubled++;
      }
      return;
    }
    unmatched++;
  }

  void settle(bool all) {
    double now = boot_clock();
    for (auto& kv : streams) {
      auto& x = kv.second;
      while (!x.missing.empty() && (all || now - x.missing.begin()->second > PATIENCE_S)) {
        counted++;
        if (x.given_up.size() < 5000) x.given_up.insert(x.missing.begin()->first);
        x.missing.erase(x.missing.begin());
      }
    }
  }

  uint64_t open() const {
    uint64_t n = 0;
    for (const auto& kv : streams) n += kv.second.missing.size();
    return n;
  }

  std::unordered_map<std::string, uint64_t> last;
  uint64_t told = 0, counted = 0, unsure = 0, reordered = 0, doubled = 0;
  bool numbered = true;
  double born = boot_clock();

  uint64_t lost() const { return std::max(told, counted); }

  void take(const rmw_message_info_t& i) {
    if (g_wire.on) {
      arrived(i.source_timestamp);
      return;
    }
    uint64_t n = i.publication_sequence_number;
    if (n == RMW_MESSAGE_INFO_SEQUENCE_NUMBER_UNSUPPORTED || n == 0) {
      numbered = false;
      return;
    }
    std::string who(reinterpret_cast<const char*>(i.publisher_gid.data), RMW_GID_STORAGE_SIZE);
    auto it = last.find(who);
    if (it == last.end()) {
      if (last.size() < 1000) last.emplace(std::move(who), n);
      if (n > 1 && boot_clock() - born > JOIN_S) unsure++;  // came later: were these sent to us?
    } else if (n > it->second) {
      counted += n - it->second - 1;
      it->second = n;
    } else if (n == it->second) {
      doubled++;
    } else {  // late, and counted as lost before
      if (counted > 0) counted--;
      reordered++;
    }
  }
};

/// rclcpp's generic subscription hides the information that comes with a
/// message in Humble, and does not report lost messages there.
class Subscription : public rclcpp::GenericSubscription {
 public:
  using Take = std::function<void(const rcl_serialized_message_t&, const rmw_message_info_t&)>;

  Subscription(rclcpp::Node& node, std::shared_ptr<rcpputils::SharedLibrary> lib,
               const std::string& topic, const std::string& type, const rclcpp::QoS& qos,
               Take take, std::function<void(uint64_t)> lost)
      : rclcpp::GenericSubscription(
            node.get_node_base_interface().get(), lib, topic, type, qos,
            unused(), options()),
        take_(std::move(take)) {
    try {
      this->add_event_handler(
          [lost](rclcpp::QOSMessageLostInfo& i) {
            if (i.total_count_change > 0) lost(static_cast<uint64_t>(i.total_count_change));
          },
          RCL_SUBSCRIPTION_MESSAGE_LOST);
    } catch (const std::exception&) {
      // Not supported here; the numbers are what there is.
    }
  }

  void handle_serialized_message(const std::shared_ptr<rclcpp::SerializedMessage>& m,
                                 const rclcpp::MessageInfo& i) override {
    take_(m->get_rcl_serialized_message(), i.get_rmw_message_info());
  }

 private:
  /// handle_serialized_message() above is what runs.
#if RCLCPP_VERSION_GTE(28, 0, 0)
  static rclcpp::AnySubscriptionCallback<rclcpp::SerializedMessage, std::allocator<void>> unused() {
    rclcpp::AnySubscriptionCallback<rclcpp::SerializedMessage, std::allocator<void>> c;
    c.set([](std::shared_ptr<rclcpp::SerializedMessage>) {});
    return c;
  }
#else
  static std::function<void(std::shared_ptr<rclcpp::SerializedMessage>)> unused() {
    return [](std::shared_ptr<rclcpp::SerializedMessage>) {};
  }
#endif
  static rclcpp::SubscriptionOptions options() {
    rclcpp::SubscriptionOptions o;
    o.use_default_callbacks = false;
    return o;
  }
  Take take_;
};

/// Decodes a message and encodes it again, which leaves exactly the fields
/// its type declares. The firmware of a GO2 appends fields that the published
/// definition does not have: Cyclone DDS ignores them, Fast DDS refuses the
/// message.
class Recoder {
 public:
  explicit Recoder(const std::string& type) {
    try {
      lib_ = rclcpp::get_typesupport_library(type, "rosidl_typesupport_introspection_cpp");
      dds_ = rclcpp::get_typesupport_library(type, "rosidl_typesupport_cpp");
#if RCLCPP_VERSION_GTE(28, 0, 0)
      auto* t = rclcpp::get_message_typesupport_handle(type, "rosidl_typesupport_introspection_cpp", *lib_);
      ts_ = rclcpp::get_message_typesupport_handle(type, "rosidl_typesupport_cpp", *dds_);
#else
      auto* t = rclcpp::get_typesupport_handle(type, "rosidl_typesupport_introspection_cpp", *lib_);
      ts_ = rclcpp::get_typesupport_handle(type, "rosidl_typesupport_cpp", *dds_);
#endif
      m_ = static_cast<const rosidl_typesupport_introspection_cpp::MessageMembers*>(t->data);
    } catch (const std::exception&) {
      m_ = nullptr;
    }
  }

  bool operator()(const rclcpp::SerializedMessage& in, rclcpp::SerializedMessage& out) const {
    if (!m_) return false;
    // The content comes from the other end: decoding it may throw.
    auto free = [](void* p) { ::operator delete(p, std::align_val_t(64)); };
    std::unique_ptr<void, decltype(free)> memory(::operator new(m_->size_of_, std::align_val_t(64)), free);
    m_->init_function(memory.get(), rosidl_runtime_cpp::MessageInitialization::ALL);
    std::unique_ptr<void, void (*)(void*)> msg(memory.get(), m_->fini_function);
    bool ok = rmw_deserialize(&in.get_rcl_serialized_message(), ts_, msg.get()) == RMW_RET_OK &&
              rmw_serialize(msg.get(), ts_, &out.get_rcl_serialized_message()) == RMW_RET_OK;
    if (!ok) rmw_reset_error();
    return ok;
  }

 private:
  std::shared_ptr<rcpputils::SharedLibrary> lib_, dds_;
  const rosidl_message_type_support_t* ts_ = nullptr;
  const rosidl_typesupport_introspection_cpp::MessageMembers* m_ = nullptr;
};

namespace intro = rosidl_typesupport_introspection_cpp;

/// How the messages of a type are laid out: every field's name, type and size,
/// inside its nested types too. Two ends that agree on it read each other's
/// messages, whatever their distributions. The same words as in relay.py.
void layout_of(const intro::MessageMembers* m, std::string& out, int depth) {
  out += "{";
  for (uint32_t i = 0; m && depth < 20 && out.size() < 200000 && i < m->member_count_; ++i) {
    const auto& f = m->members_[i];
    if (std::strcmp(f.name_, "structure_needs_at_least_one_member") == 0) continue;
    out += std::string(f.name_) + ":";
    if (f.type_id_ == intro::ROS_TYPE_MESSAGE) {
      layout_of(f.members_ ? static_cast<const intro::MessageMembers*>(f.members_->data) : nullptr, out, depth + 1);
    } else {
      out += std::to_string(static_cast<int>(f.type_id_));
    }
    if (f.string_upper_bound_ > 0) out += "<" + std::to_string(f.string_upper_bound_);
    if (f.is_array_) out += "[" + std::string(f.is_upper_bound_ ? "<" : "") + std::to_string(f.array_size_) + "]";
    out += ";";
  }
  out += "}";
}

/// Of `type`, as 16 hex digits; empty when it cannot be told.
std::string layout(const std::string& type) {
  static std::map<std::string, std::pair<std::shared_ptr<rcpputils::SharedLibrary>, std::string>> known;
  auto it = known.find(type);
  if (it != known.end()) return it->second.second;
  std::string hex;
  std::shared_ptr<rcpputils::SharedLibrary> lib;
  try {
    lib = rclcpp::get_typesupport_library(type, "rosidl_typesupport_introspection_cpp");
#if RCLCPP_VERSION_GTE(28, 0, 0)
    auto* t = rclcpp::get_message_typesupport_handle(type, "rosidl_typesupport_introspection_cpp", *lib);
#else
    auto* t = rclcpp::get_typesupport_handle(type, "rosidl_typesupport_introspection_cpp", *lib);
#endif
    std::string s;
    layout_of(static_cast<const intro::MessageMembers*>(t->data), s, 0);
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : s) h = (h ^ c) * 1099511628211ULL;
    char b[17];
    std::snprintf(b, sizeof(b), "%016llx", static_cast<unsigned long long>(h));
    hex = b;
  } catch (const std::exception&) {
  }
  // Only what is installed: names that are made up must not fill the memory.
  if (!hex.empty() && known.size() < 5000) known[type] = {lib, hex};
  return hex;
}

bool is_probe_topic(const std::string& name, bool to_robot) {
  const std::string prefix = "/lablink_probe_";
  if (name.rfind(prefix, 0) != 0) return false;
  const std::string suffix = to_robot ? "_to_robot" : "_to_here";
  return name.size() > prefix.size() + suffix.size() &&
         name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
}

/// Services, actions and nodes (their parameters) the user named with --call.
/// Both ends keep to it.
std::unordered_set<std::string> g_call;

/// Whose service `name` is, if it may be called: 1 a service of that name, 2
/// of an action, 3 a parameter service. `owner`: the name the user gave.
int permitted(const std::string& name, std::string& owner) {
  if (g_call.count(name)) {
    owner = name;
    return 1;
  }
  auto cut = [&](const std::string& tail) {
    if (name.size() <= tail.size() || name.compare(name.size() - tail.size(), tail.size(), tail) != 0) return false;
    owner = name.substr(0, name.size() - tail.size());
    return g_call.count(owner) > 0;
  };
  for (const char* t : {"/_action/send_goal", "/_action/cancel_goal", "/_action/get_result"}) {
    if (cut(t)) return 2;
  }
  for (const char* t : {"/get_parameters", "/set_parameters", "/list_parameters", "/describe_parameters", "/get_parameter_types", "/set_parameters_atomically"}) {
    if (cut(t)) return 3;
  }
  return 0;
}

/// What a permitted action reports: only from the robot to here.
bool is_action_topic(const std::string& name) {
  for (const std::string t : {"/_action/feedback", "/_action/status"}) {
    if (name.size() > t.size() && name.compare(name.size() - t.size(), t.size(), t) == 0) return g_call.count(name.substr(0, name.size() - t.size())) > 0;
  }
  return false;
}

/// package/srv/Type or package/action/Type_SendGoal
bool valid_service_type(const std::string& t) {
  auto a = t.find('/'), b = t.rfind('/');
  if (t.size() > 256 || a == std::string::npos || a == 0 || b <= a || b + 1 >= t.size()) return false;
  auto kind = t.substr(a + 1, b - a - 1);
  auto word = [](const std::string& w) { return std::isalpha(static_cast<unsigned char>(w[0])) && std::all_of(w.begin(), w.end(), [](unsigned char c) { return std::isalnum(c) || c == '_'; }); };
  return (kind == "srv" || kind == "action") && word(t.substr(0, a)) && word(t.substr(b + 1));
}

using Library = std::shared_ptr<rcpputils::SharedLibrary>;

/// One half of a service, a request or an answer, as a plain message.
class Half {
 public:
  using Memory = std::unique_ptr<void, std::function<void(void*)>>;
  Half() = default;
  Half(const std::string& type, const Library& intro_lib, const Library& lib) {
#if RCLCPP_VERSION_GTE(28, 0, 0)
    auto* t = rclcpp::get_message_typesupport_handle(type, "rosidl_typesupport_introspection_cpp", *intro_lib);
    ts_ = rclcpp::get_message_typesupport_handle(type, "rosidl_typesupport_cpp", *lib);
#else
    auto* t = rclcpp::get_typesupport_handle(type, "rosidl_typesupport_introspection_cpp", *intro_lib);
    ts_ = rclcpp::get_typesupport_handle(type, "rosidl_typesupport_cpp", *lib);
#endif
    m_ = static_cast<const intro::MessageMembers*>(t->data);
  }
  Memory make() const {
    void* p = ::operator new(m_->size_of_, std::align_val_t(64));
    m_->init_function(p, rosidl_runtime_cpp::MessageInitialization::ALL);
    auto fini = m_->fini_function;
    return Memory(p, [fini](void* x) {
      fini(x);
      ::operator delete(x, std::align_val_t(64));
    });
  }
  bool write(const void* msg, std::vector<uint8_t>& out) const {
    rclcpp::SerializedMessage s;
    if (rmw_serialize(msg, ts_, &s.get_rcl_serialized_message()) != RMW_RET_OK) {
      rmw_reset_error();
      return false;
    }
    const auto& r = s.get_rcl_serialized_message();
    out.insert(out.end(), r.buffer, r.buffer + r.buffer_length);
    return true;
  }
  /// The bytes come from the other end: anything may be wrong with them.
  bool read(const uint8_t* b, size_t n, void* msg) const {
    if (n < 4) return false;
    rclcpp::SerializedMessage s(n);
    std::memcpy(s.get_rcl_serialized_message().buffer, b, n);
    s.get_rcl_serialized_message().buffer_length = n;
    try {
      if (rmw_deserialize(&s.get_rcl_serialized_message(), ts_, msg) == RMW_RET_OK) return true;
      rmw_reset_error();
    } catch (const std::exception&) {
    }
    return false;
  }

 private:
  const rosidl_message_type_support_t* ts_ = nullptr;
  const intro::MessageMembers* m_ = nullptr;
};

/// A service whose type is known only by name. rclcpp has none that works in
/// Humble; these are rcl's own calls, asked in every turn of the loop.
struct ServiceType {
  Library intro_lib, lib;
  const rosidl_service_type_support_t* ts = nullptr;
  Half request, answer;
  explicit ServiceType(const std::string& type) {
    intro_lib = rclcpp::get_typesupport_library(type, "rosidl_typesupport_introspection_cpp");
    lib = rclcpp::get_typesupport_library(type, "rosidl_typesupport_cpp");
    std::string s = "rosidl_typesupport_cpp__get_service_type_support_handle__";
    for (char c : type) s += c == '/' ? std::string("__") : std::string(1, c);
    using Get = const rosidl_service_type_support_t* (*)();
    ts = reinterpret_cast<Get>(lib->get_symbol(s))();
    request = Half(type + "_Request", intro_lib, lib);
    answer = Half(type + "_Response", intro_lib, lib);
  }
};

struct Service {
  uint32_t id = 0;
  std::string name, type;
  std::unique_ptr<ServiceType> t;
  rclcpp::Node::SharedPtr node;
  rcl_service_t server = rcl_get_zero_initialized_service();
  rcl_client_t client = rcl_get_zero_initialized_client();
  bool serves = false, calls = false;
  std::map<int64_t, uint64_t> asked;              // robot: the request's number -> call
  std::map<uint64_t, rmw_request_id_t> open;      // here: call -> who asked

  rcl_node_t* handle() const { return node->get_node_base_interface()->get_rcl_node_handle(); }
  Service(rclcpp::Node::SharedPtr n, uint32_t i, const std::string& nm, const std::string& ty, bool here) : id(i), name(nm), type(ty), t(new ServiceType(ty)), node(std::move(n)) {
    rcl_ret_t r;
    if (here) {
      auto o = rcl_service_get_default_options();
      r = rcl_service_init(&server, handle(), t->ts, name.c_str(), &o);
      serves = r == RCL_RET_OK;
    } else {
      auto o = rcl_client_get_default_options();
      r = rcl_client_init(&client, handle(), t->ts, name.c_str(), &o);
      calls = r == RCL_RET_OK;
    }
    if (r != RCL_RET_OK) {
      rcl_reset_error();
      throw std::runtime_error("cannot create " + name);
    }
  }
  Service(const Service&) = delete;
  Service& operator=(const Service&) = delete;
  ~Service() {
    if (serves && rcl_service_fini(&server, handle()) != RCL_RET_OK) rcl_reset_error();
    if (calls && rcl_client_fini(&client, handle()) != RCL_RET_OK) rcl_reset_error();
  }
};

bool is_ordinary(const std::string& name, const std::unordered_set<std::string>& send_set) {
  if (send_set.count(name) || name == "/rosout" || name == "/parameter_events") return false;
  size_t pos = 0;
  while (pos < name.size()) {
    auto next = name.find('/', pos);
    if (next == std::string::npos) next = name.size();
    if (next > pos && name[pos] == '_') return false;
    pos = next + 1;
  }
  return true;
}

bool is_carried(const std::string& name, bool to_robot, const std::unordered_set<std::string>& send_set) {
  if (name.rfind("/lablink_probe_", 0) == 0) return is_probe_topic(name, to_robot);
  return to_robot ? (send_set.count(name) > 0) : is_ordinary(name, send_set) || is_action_topic(name);
}

struct QueuedMsg {
  double enqueued_at;
  std::vector<uint8_t> body;
  bool latched;
};

struct TopicQueue {
  uint32_t id = 0;
  std::deque<QueuedMsg> q;
  size_t bytes = 0;
  uint64_t turn = 0;
};

struct InflightChunk {
  uint32_t mid = 0;
  uint32_t tid = 0;
  FrameKind kind = DATA;
  std::vector<uint8_t> body;
  size_t off = 0;
  bool active = false;
};

class Sender {
 public:
  explicit Sender(bool here) : here_(here) {}

  void start() {
    th_ = std::thread([this] { run(); });
  }

  void put_control(FrameKind kind, std::vector<uint8_t> body) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      control_bytes_ += body.size() + 64;
      if (control_bytes_ <= MAX_CONTROL) {
        ctrl_q_.push_back({kind, std::move(body)});
        cv_.notify_one();
        return;
      }
    }
    // Not under the lock: the last words read the counts.
    die("the other end does not read");
  }

  /// A call or an answer. In pieces, so that a map does not hold up a scan.
  bool put_service(FrameKind kind, const std::vector<uint8_t>& body) {
    std::lock_guard<std::mutex> lk(mu_);
    if (body.size() > MAX_FRAME || svc_bytes_ + body.size() > MAX_SVC_QUEUE) return false;
    uint32_t mid = ++svc_seq_;
    for (size_t off = 0; off < body.size(); off += CHUNK_SIZE) {
      size_t n = std::min(CHUNK_SIZE, body.size() - off);
      PartHead h {mid, static_cast<uint8_t>(kind), static_cast<uint8_t>(off + n == body.size()), static_cast<uint32_t>(body.size())};
      std::vector<uint8_t> b(sizeof(h) + n);
      std::memcpy(b.data(), &h, sizeof(h));
      std::memcpy(b.data() + sizeof(h), body.data() + off, n);
      svc_bytes_ += b.size();
      svc_q_.push_back(std::move(b));
    }
    cv_.notify_one();
    return true;
  }

  /// Topic `id` is gone. Said after the rest of its message that is on its
  /// way, which nobody could place any more otherwise, and before the offer
  /// that may take its place.
  void withdraw(uint32_t id) {
    forget(id, true);
    std::vector<uint8_t> b(4);
    std::memcpy(b.data(), &id, 4);
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (inflight_.active && (inflight_.tid == id || !later_.empty())) {
        later_.push_back({GONE, std::move(b)});
        return;
      }
    }
    put_control(GONE, std::move(b));
  }

  void offer(std::vector<uint8_t> body) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (!later_.empty()) {
        later_.push_back({OFFER, std::move(body)});
        return;
      }
    }
    put_control(OFFER, std::move(body));
  }

  void set_peer_caps(bool chunk, bool z, bool chunk_ack) {
    std::lock_guard<std::mutex> lk(mu_);
    cap_chunk_ = chunk;
    cap_z_ = z;
    cap_chunk_ack_ = chunk_ack;
  }

  void mark_probe(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    probes_.insert(id);
  }

  void enqueue_message(uint32_t id, const uint8_t* raw, size_t raw_len, bool latched, double age, bool best_effort) {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t n = ++seq_[id];
    if (!probes_.count(id)) read_count_++;
    size_t body_len = sizeof(DataHead) + raw_len;
    if (body_len > MAX_FRAME) {
      lose(id);
      return;
    }
    std::vector<uint8_t> body(body_len);
    DataHead h {id, boot_clock() - age, n};
    std::memcpy(body.data(), &h, sizeof(h));
    if (raw_len > 0) std::memcpy(body.data() + sizeof(h), raw, raw_len);

    auto& t = topics_[id];
    t.id = id;
    if (best_effort && !latched && body_len > SMALL_FRAME) {
      while (!t.q.empty() && !t.q.front().latched) drop_front(t);
    }
    while (total_bytes_ > 0 && total_bytes_ + body_len > MAX_QUEUE) {
      TopicQueue* victim = nullptr;
      for (auto& kv : topics_) {
        if (!kv.second.q.empty() && !kv.second.q.front().latched) {
          if (!victim || kv.second.bytes > victim->bytes) victim = &kv.second;
        }
      }
      if (!victim && !latched) {
        lose(id);
        return;
      }
      if (!victim) {
        for (auto& kv : topics_) {
          if (!kv.second.q.empty() && (!victim || kv.second.bytes > victim->bytes)) victim = &kv.second;
        }
      }
      if (!victim) break;
      drop_front(*victim);
    }
    if (t.q.empty()) t.turn = std::max(t.turn, turn_);
    t.q.push_back({mono_clock(), std::move(body), latched});
    t.bytes += body_len;
    total_bytes_ += body_len;
    cv_.notify_one();
  }

  /// A message that was read and is not worth sending any more.
  void refuse(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!probes_.count(id)) read_count_++;
    lose(id);
  }

  /// What the link carried since the last call. It is full when messages
  /// were dropped meanwhile; then its rate is what it can do.
  std::string load(const std::map<uint32_t, std::string>& names,
                   const std::map<uint32_t, uint64_t>& before) {
    std::lock_guard<std::mutex> lk(mu_);
    double now = mono_clock(), s = std::max(now - load_at_, 0.001);
    auto top = [&](std::vector<std::pair<uint64_t, std::string>> v) {
      std::sort(v.rbegin(), v.rend());
      std::string o = "{";
      for (size_t i = 0; i < v.size() && i < 5 && v[i].first > 0; ++i) {
        o += (i ? "," : "") + json_str(v[i].second.substr(0, 200)) + ":" + std::to_string(v[i].first);
      }
      return o + "}";
    };
    std::vector<std::pair<uint64_t, std::string>> traffic, drops;
    for (const auto& kv : names) {
      auto c = count_.find(kv.first);
      uint64_t bytes = c == count_.end() ? 0 : c->second.first, was = load_sent_[kv.first];
      traffic.push_back({static_cast<uint64_t>(static_cast<double>(bytes - std::min(was, bytes)) * 8 / s), kv.second});
      load_sent_[kv.first] = bytes;
      auto b = before.find(kv.first);
      drops.push_back({(c == count_.end() ? 0 : c->second.second) + (b == before.end() ? 0 : b->second), kv.second});
    }
    std::string o = "\"rate_bps\":" + std::to_string(static_cast<uint64_t>(static_cast<double>(acked_ - load_acked_) * 8 / s)) +
                    ",\"full\":" + (dropped_ > load_dropped_ ? "true" : "false") + ",\"dropped\":" + std::to_string(lost_) +
                    ",\"unwanted\":" + std::to_string(unwanted_) + ",\"dropped_by\":" + top(drops) + ",\"traffic_bps\":" + top(traffic);
    load_at_ = now;
    load_acked_ = acked_;
    load_dropped_ = dropped_;
    return o;
  }

  bool waiting(uint32_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = topics_.find(id);
    return it != topics_.end() && !it->second.q.empty();
  }

  void forget(uint32_t id, bool gone) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = topics_.find(id);
    if (it != topics_.end()) {
      total_bytes_ -= it->second.bytes;
      for (size_t k = 0; k < it->second.q.size(); ++k) {
        if (gone || here_) lose(id);
        else if (!probes_.count(id)) unwanted_++;  // nobody there listens any more
      }
      topics_.erase(it);
    }
    if (gone) {
      seq_.erase(id);
      count_.erase(id);
      load_sent_.erase(id);
      z_skip_.erase(id);
      probes_.erase(id);
    }
  }

  void on_ack(uint64_t total, uint64_t done, uint64_t refused) {
    std::lock_guard<std::mutex> lk(mu_);
    confirmed_ = std::max(confirmed_, std::min(done, sent_nonprobe_));
    refused_ = std::max(refused_, std::min(refused, sent_nonprobe_ - confirmed_));
    double now = mono_clock();
    double at = now;
    while (!way_.empty() && way_.front().first <= total) {
      at = way_.front().second;
      way_.pop_front();
    }
    acked_ = std::max(acked_, std::min(total, out_));
    double lag = now - at;
    if (lag > 0.0) {
      base_lag_ = (base_lag_ < 0.0) ? lag : std::min(base_lag_, lag);
      if (now - changed_ > lag) {
        if (lag > base_lag_ + LAG_S) {
          window_ = std::max<size_t>(MIN_WINDOW, window_ * 7 / 10);
          changed_ = now;
        } else if (full_) {
          window_ = std::min<size_t>(MAX_WINDOW, window_ * 5 / 4);
          changed_ = now;
        }
        full_ = false;
      }
    }
    cv_.notify_one();
  }

  struct StatsSnap {
    uint64_t messages = 0, bytes = 0, lost = 0, read = 0, confirmed = 0, refused = 0;
  };
  StatsSnap snapshot() {
    std::lock_guard<std::mutex> lk(mu_);
    return {messages_, bytes_out_.load(std::memory_order_relaxed), lost_, read_count_, confirmed_, refused_};
  }

 private:
  void lose(uint32_t id) {
    dropped_++;
    count_[id].second++;
    if (!probes_.count(id)) lost_++;
  }

  void drop_front(TopicQueue& t) {
    size_t n = t.q.front().body.size();
    t.q.pop_front();
    t.bytes -= n;
    total_bytes_ -= n;
    lose(t.id);
  }

  bool next_frame(FrameKind& out_kind, std::vector<uint8_t>& out_body) {
    if (!ctrl_q_.empty()) {
      auto item = std::move(ctrl_q_.front());
      ctrl_q_.pop_front();
      control_bytes_ -= item.second.size() + 64;
      out_kind = item.first;
      out_body = std::move(item.second);
      return true;
    }
    svc_turn_ = !svc_turn_;
    if (!svc_q_.empty() && out_ - acked_ >= window_) full_ = true;
    if (!svc_q_.empty() && out_ - acked_ < window_ && (svc_turn_ || (total_bytes_ == 0 && !inflight_.active))) {
      out_body = std::move(svc_q_.front());
      svc_q_.pop_front();
      svc_bytes_ -= out_body.size();
      out_ += out_body.size();
      way_.push_back({out_, mono_clock()});
      out_kind = SVC_PART;
      return true;
    }
    double now = mono_clock();
    for (auto& kv : topics_) {
      auto& t = kv.second;
      while (!t.q.empty() && !t.q.front().latched && now - t.q.front().enqueued_at > QUEUE_S) {
        drop_front(t);
      }
    }
    TopicQueue* small_t = nullptr;
    TopicQueue* any_t = nullptr;
    for (auto& kv : topics_) {
      auto& t = kv.second;
      if (t.q.empty()) continue;
      if (!any_t || t.turn < any_t->turn) any_t = &t;
      if (t.q.front().body.size() <= SMALL_FRAME &&
          (!inflight_.active || t.id != inflight_.tid)) {
        if (!small_t || t.turn < small_t->turn) small_t = &t;
      }
    }

    TopicQueue* chosen = nullptr;
    if (small_t && out_ - acked_ < window_ + 256 * 1024) {
      chosen = small_t;
    } else if (inflight_.active) {
      if (cap_chunk_ack_ && out_ - acked_ >= window_) {
        full_ = true;
        return false;
      }
      size_t end = std::min(inflight_.body.size(), inflight_.off + CHUNK_SIZE);
      size_t chunk_len = end - inflight_.off;
      uint8_t flags = (inflight_.off == 0 ? 1 : 0) | (end == inflight_.body.size() ? 2 : 0);
      if (inflight_.kind == DATA_Z) flags |= 4;
      ChunkHead ch {inflight_.mid, flags, static_cast<uint32_t>(inflight_.body.size())};
      out_body.resize(sizeof(ch) + chunk_len);
      std::memcpy(out_body.data(), &ch, sizeof(ch));
      std::memcpy(out_body.data() + sizeof(ch), inflight_.body.data() + inflight_.off, chunk_len);
      inflight_.off = end;
      if (end == inflight_.body.size()) {
        inflight_.active = false;
        for (auto& f : later_) {
          control_bytes_ += f.second.size() + 64;
          ctrl_q_.push_back(std::move(f));
        }
        later_.clear();
      }
      if (cap_chunk_ack_) {
        out_ += chunk_len;
        way_.push_back({out_, now});
      }
      out_kind = CHUNK;
      return true;
    } else if (!any_t) {
      return false;
    } else {
      if (out_ - acked_ >= window_) {
        full_ = true;
        return false;
      }
      chosen = any_t;
    }

    turn_ = std::max(turn_, chosen->turn);
    auto body = std::move(chosen->q.front().body);
    chosen->q.pop_front();
    size_t blen = body.size();
    chosen->bytes -= blen;
    chosen->turn += blen;
    total_bytes_ -= blen;
    messages_++;
    count_[chosen->id].first += blen;
    if (!probes_.count(chosen->id)) sent_nonprobe_++;

    FrameKind kind = DATA;
    if (cap_z_ && blen >= Z_MIN_BYTES) {
      int& skip = z_skip_[chosen->id];
      if (skip > 0) {
        skip--;
      } else {
        std::vector<uint8_t> zsample, zfull;
        size_t slen = std::min<size_t>(blen, 4096);
        if (zlib_compress_fast(body.data(), slen, zsample) && zsample.size() * 100 < slen * 90 &&
            zlib_compress_fast(body.data(), blen, zfull) && zfull.size() * 100 < blen * 85) {
          body = std::move(zfull);
          kind = DATA_Z;
        } else {
          skip = 50;
        }
      }
    }

    if (cap_chunk_ && body.size() > CHUNK_SIZE) {
      chunk_seq_++;
      ChunkHead ch {chunk_seq_, static_cast<uint8_t>(1 | (kind == DATA_Z ? 4 : 0)),
                    static_cast<uint32_t>(body.size())};
      out_body.resize(sizeof(ch) + CHUNK_SIZE);
      std::memcpy(out_body.data(), &ch, sizeof(ch));
      std::memcpy(out_body.data() + sizeof(ch), body.data(), CHUNK_SIZE);
      inflight_ = {chunk_seq_, chosen->id, kind, std::move(body), CHUNK_SIZE, true};
      out_ += cap_chunk_ack_ ? CHUNK_SIZE : blen;
      way_.push_back({out_, now});
      out_kind = CHUNK;
      return true;
    }

    out_ += blen;
    way_.push_back({out_, now});
    out_kind = kind;
    out_body = std::move(body);
    return true;
  }

  void run() {
    write_all(MAGIC, MAGIC_LEN);
    while (true) {
      FrameKind kind = DATA;
      std::vector<uint8_t> body;
      {
        std::unique_lock<std::mutex> lk(mu_);
        while (!next_frame(kind, body)) {
          if (total_bytes_ > 0 || !svc_q_.empty() || inflight_.active) {
            cv_.wait_for(lk, std::chrono::milliseconds(50));
          } else {
            cv_.wait(lk);
          }
        }
      }
      uint32_t len = static_cast<uint32_t>(body.size());
      uint8_t hdr[5];
      std::memcpy(hdr, &len, 4);
      hdr[4] = static_cast<uint8_t>(kind);
      write_all(hdr, 5);
      if (!body.empty()) write_all(body.data(), body.size());
      bytes_out_.fetch_add(body.size() + 5, std::memory_order_relaxed);
    }
  }

  const bool here_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::thread th_;
  std::unordered_map<uint32_t, std::pair<uint64_t, uint64_t>> count_;  // bytes sent, messages dropped
  std::unordered_map<uint32_t, uint64_t> load_sent_;
  double load_at_ = mono_clock();
  uint64_t load_acked_ = 0, load_dropped_ = 0, unwanted_ = 0;
  std::deque<std::pair<FrameKind, std::vector<uint8_t>>> ctrl_q_;
  std::vector<std::pair<FrameKind, std::vector<uint8_t>>> later_;  // at most MAX_TOPICS of each
  std::deque<std::vector<uint8_t>> svc_q_;
  size_t svc_bytes_ = 0;
  uint32_t svc_seq_ = 0;
  bool svc_turn_ = false;
  std::unordered_map<uint32_t, TopicQueue> topics_;
  std::unordered_map<uint32_t, uint64_t> seq_;
  std::unordered_map<uint32_t, int> z_skip_;
  std::unordered_set<uint32_t> probes_;
  std::deque<std::pair<uint64_t, double>> way_;
  InflightChunk inflight_;
  uint32_t chunk_seq_ = 0;
  size_t total_bytes_ = 0, control_bytes_ = 0, window_ = INIT_WINDOW;
  uint64_t turn_ = 0, out_ = 0, acked_ = 0;
  uint64_t messages_ = 0, dropped_ = 0, lost_ = 0;
  std::atomic<uint64_t> bytes_out_ {0};
  uint64_t read_count_ = 0, sent_nonprobe_ = 0, confirmed_ = 0, refused_ = 0;
  double base_lag_ = -1.0, changed_ = 0.0;
  bool full_ = false, cap_chunk_ = false, cap_z_ = false, cap_chunk_ack_ = false;
};

struct OfferEntry {
  uint32_t id = 0;
  std::string type;
  bool be = false;
  bool tl = false;
  std::shared_ptr<Subscription> sub;
  std::shared_ptr<Ledger> ledger;
  int tries = 0;
};

bool ends_with(const std::string& s, const std::string& end) {
  return s.size() >= end.size() && s.compare(s.size() - end.size(), end.size(), end) == 0;
}

struct ImportEntry {
  std::string name;
  rclcpp::GenericPublisher::SharedPtr pub;
  bool wanted = false;
  bool latched = false;
  uint64_t last_seq = 0;
  std::string type;
  std::shared_ptr<Recoder> recoder;  // set once this topic turned out to need it
  bool be = false;
  std::vector<uint8_t> state {};  // here: what an action last said about its goals
};

struct ChunkBuf {
  std::vector<uint8_t> data;
  uint32_t total = 0;
  bool compressed = false;
};

}  // namespace

/// In place of the C library's, for every library in this process.
extern "C" __attribute__((visibility("default"))) ssize_t recvmsg(int fd, struct msghdr* m, int flags) {
  static const auto real = reinterpret_cast<ssize_t (*)(int, struct msghdr*, int)>(dlsym(RTLD_NEXT, "recvmsg"));
  ssize_t n = real(fd, m, flags);
  if (n > 0 && g_wire.on.load(std::memory_order_relaxed) && m->msg_iovlen > 0 && !(flags & MSG_PEEK)) {
    int e = errno;
    g_wire.packet(static_cast<const uint8_t*>(m->msg_iov[0].iov_base), std::min(static_cast<size_t>(n), m->msg_iov[0].iov_len));
    errno = e;
  }
  return n;
}

int main(int argc, char** argv) {
  g_main = std::this_thread::get_id();
  // It runs at all, so every library and symbol it needs is here: what
  // LabLink asks before it trusts this machine with it.
  if (argc == 2 && std::strcmp(argv[1], "--check") == 0) {
    const char* d = std::getenv("ROS_DISTRO");
    if (!d || std::strcmp(d, LABLINK_DISTRO) != 0) {
      std::printf("built for ROS 2 %s, not %s\n", LABLINK_DISTRO, d ? d : "none");
      return 1;
    }
    std::printf("lablink-ros-relay ok\n");
    return 0;
  }
  // For tests: what the two relay programs must agree on.
  if (argc > 2 && std::strcmp(argv[1], "--layout") == 0) {
    for (int i = 2; i < argc; ++i) std::printf("%s %s\n", argv[i], layout(argv[i]).c_str());
    return 0;
  }
  // A session that broke is an error of write(), not the end: the last count
  // has still to be said.
  signal(SIGPIPE, SIG_IGN);
  if (argc < 2) die("missing config json", 2);
  Json cfg;
  if (!JsonParser::parse(argv[1], cfg)) die("the configuration is not JSON", 2);
  bool here = cfg.at("side").str == "here";
  std::string hex = cfg.at("hex").str;
  double dead_s = cfg.at("dead_s").kind == Json::NUM ? cfg.at("dead_s").num : 10.0;
  auto send_set = cfg.at("send").strings();
  g_call = cfg.at("call").strings();

  g_out_fd = ::dup(STDOUT_FILENO);
  ::dup2(STDERR_FILENO, STDOUT_FILENO);

  // Large messages reach the programs here through shared memory. Without
  // enough of it DDS takes UDP, which loses them without a word.
  std::string no_memory;
  if (here) sweep_memory();
  struct statvfs shm {};
  if (here && statvfs("/dev/shm", &shm) == 0) {
    double free_mb = static_cast<double>(shm.f_bavail) * static_cast<double>(shm.f_frsize) / 1048576.0;
    if (free_mb < 80.0) {
      no_memory = "this computer has only " + std::to_string(static_cast<int>(free_mb)) +
                  " MB of shared memory free (/dev/shm), the relay needs 80: images and point clouds may be lost on their way to your programs";
    }
  }
  const char* ros_argv[] = {"lablink-ros-relay", "--ros-args", "--disable-external-lib-logs"};
  rclcpp::init(3, ros_argv);

  rclcpp::NodeOptions opts;
  opts.enable_rosout(false);
  opts.start_parameter_services(false);
  opts.use_global_arguments(false);
  auto node = std::make_shared<rclcpp::Node>("_lablink_relay_" + hex, opts);

  Sender tx(here);
  tx.start();
  std::string hello = "{\"caps\":[\"chunk\",\"z\",\"chunk_ack\"],\"runtime\":\"native-cpp\"}";
  tx.put_control(HELLO, std::vector<uint8_t>(hello.begin(), hello.end()));

  std::mutex inbox_mu;
  std::condition_variable inbox_cv;
  std::deque<std::pair<FrameKind, std::vector<uint8_t>>> inbox;
  size_t inbox_bytes = 0;
  std::atomic<double> last_rx {mono_clock()};
  std::atomic<uint64_t> rx_bytes {0};

  std::thread reader([&] {
    std::string seen;
    int limit = 65536;
    while (seen.size() < MAGIC_LEN || seen.compare(seen.size() - MAGIC_LEN, MAGIC_LEN, MAGIC) != 0) {
      char c = 0;
      read_exact(&c, 1, last_rx);
      seen.push_back(c);
      if (seen.size() > MAGIC_LEN) seen.erase(0, seen.size() - MAGIC_LEN);
      if (--limit < 0) die("the other end does not speak the relay protocol");
    }
    while (true) {
      uint8_t hdr[5];
      read_exact(hdr, 5, last_rx);
      uint32_t n = 0;
      std::memcpy(&n, hdr, 4);
      auto kind = static_cast<FrameKind>(hdr[4]);
      if (n > MAX_FRAME || (kind != DATA && kind != CHUNK && kind != DATA_Z && kind != SVC_PART && n > 4096) || (kind == SVC_PART && n > CHUNK_SIZE + sizeof(PartHead))) {
        die("oversized frame");
      }
      std::vector<uint8_t> body(n);
      if (n > 0) read_exact(body.data(), n, last_rx);
      rx_bytes.fetch_add(n + 5, std::memory_order_relaxed);
      {
        std::unique_lock<std::mutex> lk(inbox_mu);
        inbox_cv.wait(lk, [&] { return inbox.size() < 2000 && inbox_bytes < MAX_INBOX; });
        inbox_bytes += body.size();
        inbox.push_back({kind, std::move(body)});
      }
    }
  });
  reader.detach();

  std::map<std::string, OfferEntry> offers;
  std::unordered_map<uint32_t, ImportEntry> imports;
  std::unordered_map<uint32_t, ChunkBuf> chunks;
  std::deque<std::pair<double, rclcpp::GenericPublisher::SharedPtr>> leaving;  // until when
  std::set<std::string> conflicts, skipped, differs;
  std::string peer_runtime, said_missing;
  Json remote, theirs;  // the robot's report, and the types it cannot load
  Stalls stalls;
  Ledger closed;  // the sums of the subscriptions that ended
  uint64_t doubled_count = 0;
  const std::string rmw = rmw_get_implementation_identifier();
  const bool cyclone = rmw.find("cyclonedds") != std::string::npos;
  auto probe = [](const std::string& n) { return n.rfind("/lablink_probe_", 0) == 0; };
  g_wire.on = cyclone;
  std::map<Guid, std::shared_ptr<Ledger>> writers;  // whose packets belong to which subscription
  std::map<Guid, std::deque<Wire::Seen>> strangers;  // of the last moments, whose topic is not known yet
  uint64_t closed_unmatched = 0;
  auto know = [&](const OfferEntry& o, const std::vector<rclcpp::TopicEndpointInfo>& infos) {
    if (!cyclone || !o.ledger) return;
    for (const auto& i : infos) {
      Guid g;
      std::copy_n(i.endpoint_gid().begin(), g.size(), g.begin());
      if (!writers.emplace(g, o.ledger).second) continue;
      o.ledger->writer(g, boot_clock() - o.ledger->born > 0.1);
      if (auto s = strangers.find(g); s != strangers.end()) {
        for (const auto& x : s->second) o.ledger->packet(x);
        strangers.erase(s);
      }
    }
  };
  // Before a message is counted, the packets it came in are.
  auto read_wire = [&] {
    if (!cyclone) return;
    std::deque<Wire::Seen> seen;
    {
      std::lock_guard<std::mutex> lk(g_wire.mu);
      seen.swap(g_wire.seen);
      if (g_wire.overflow) closed.unsure++;
      g_wire.overflow = false;
    }
    double now = boot_clock();
    for (const auto& x : seen) {
      if (auto w = writers.find(x.writer); w != writers.end()) {
        w->second->packet(x);
      } else if (strangers.size() < 1000) {
        strangers[x.writer].push_back(x);
      }
    }
    for (auto i = strangers.begin(); i != strangers.end();) {
      auto& q = i->second;
      while (!q.empty() && (now - q.front().at > 1.0 || q.size() > 1000)) q.pop_front();
      i = q.empty() ? strangers.erase(i) : std::next(i);
    }
  };
  auto finish = [&](const std::string& name, OfferEntry& o, bool gone = true) {
    if (o.ledger) {
      read_wire();
      // Nobody waits any more for what is still under way, unless the
      // publisher ended: then it was its last word.
      if (gone) o.ledger->settle(true);
      else if (!probe(name)) closed.unsure += o.ledger->open();
      // Without packets to go by, a gap shows only when something follows it.
      if (gone && !cyclone && o.be && o.ledger->lost() > 0) o.ledger->unsure++;
      for (auto i = writers.begin(); i != writers.end();) i = i->second == o.ledger ? writers.erase(i) : std::next(i);
      if (!probe(name)) closed_unmatched += o.ledger->unmatched;
    }
    if (o.ledger && !probe(name)) {
      closed.told += o.ledger->lost();
      closed.unsure += o.ledger->unsure;
      closed.reordered += o.ledger->reordered;
      closed.doubled += o.ledger->doubled;
    }
    o.ledger.reset();
    o.sub.reset();
  };
  uint64_t waiting = 0;
  auto tally = [&] {
    Ledger t;
    waiting = 0;
    t.unmatched = closed_unmatched;
    t.told = closed.told;
    t.unsure = closed.unsure + stalls.count;
    t.reordered = closed.reordered;
    t.doubled = closed.doubled;
    for (const auto& kv : offers) {
      if (!kv.second.ledger || probe(kv.first)) continue;
      t.told += kv.second.ledger->lost();
      t.unsure += kv.second.ledger->unsure;
      t.reordered += kv.second.ledger->reordered;
      t.doubled += kv.second.ledger->doubled;
      t.numbered = t.numbered && kv.second.ledger->numbered;
      t.unmatched += kv.second.ledger->unmatched;
      waiting += kv.second.ledger->open();
    }
    return t;
  };
  auto uncounted = [&](const Ledger& t) -> std::string {
    if (t.unmatched > 0) return std::to_string(t.unmatched) + " message(s) came another way than in packets, so losses among them are not seen";
    return t.numbered ? "" : "no sequence numbers from " + rmw;
  };
  uint32_t next_id = 0;
  bool peer_up = false;
  bool peer_chunk_ack = false;
  int rtt_ms = -1;
  uint64_t rx_count = 0, done_count = 0, gaps_count = 0, late_count = 0, unpub_count = 0;
  uint64_t handled_bytes = 0, told_ack_bytes = 0;
  double told_ack_at = 0.0;
  double age_ref = 0.0, age_at = boot_clock();
  bool age_init = false;

  auto age_late = [&](double stamp) {
    double t = boot_clock();
    double d = t - stamp;
    if (!age_init) {
      age_ref = d;
      age_init = true;
    } else {
      age_ref = std::min(age_ref + 6e-4 * (t - age_at), d);
    }
    age_at = t;
    return d - age_ref;
  };

  auto make_qos = [](bool be, bool tl, size_t depth) {
    rclcpp::QoS q{rclcpp::KeepLast(depth)};
    q.reliability(be ? RMW_QOS_POLICY_RELIABILITY_BEST_EFFORT : RMW_QOS_POLICY_RELIABILITY_RELIABLE);
    q.durability(tl ? RMW_QOS_POLICY_DURABILITY_TRANSIENT_LOCAL : RMW_QOS_POLICY_DURABILITY_VOLATILE);
    return q;
  };

  auto ack_now = [&] {
    double now = mono_clock();
    if (handled_bytes != told_ack_bytes &&
        (handled_bytes - told_ack_bytes >= 16384 || now - told_ack_at > 0.015)) {
      told_ack_bytes = handled_bytes;
      told_ack_at = now;
      std::vector<uint8_t> b(24);
      std::memcpy(b.data(), &handled_bytes, 8);
      std::memcpy(b.data() + 8, &done_count, 8);
      std::memcpy(b.data() + 16, &unpub_count, 8);
      tx.put_control(ACK, std::move(b));
    }
  };

  // Publish a message here; false when nobody can have got it. The other end
  // may send more than the type declares (Recoder). Only towards this
  // computer: a robot must refuse a command its definition does not fit, not
  // guess.
  auto deliver = [&](ImportEntry& imp, const uint8_t* raw, size_t n) {
    // Every serialized message has a header of four bytes. Cyclone DDS does
    // not refuse one without it, it crashes.
    if (n < 4) return false;
    rclcpp::SerializedMessage sm(n);
    auto& m = sm.get_rcl_serialized_message();
    std::memcpy(m.buffer, raw, n);
    m.buffer_length = n;
    bool sent = false;
    if (!imp.recoder) {
      try {
        imp.pub->publish(sm);
        sent = true;
      } catch (const std::exception&) {
        if (!rclcpp::ok()) die("stopped by a signal");
      }
    }
    if (!sent && here) {
      auto again = imp.recoder ? imp.recoder : std::make_shared<Recoder>(imp.type);
      rclcpp::SerializedMessage plain;
      try {
        if ((*again)(sm, plain)) {
          imp.pub->publish(plain);
          sent = true;
          imp.recoder = again;
        }
      } catch (const std::exception&) {
      }
    }
    // Wanted, but whoever wants it is not found again yet: lost.
    return sent && !(imp.wanted && !imp.latched && stalls.dazed() && imp.pub->get_subscription_count() == 0);
  };

  auto handle_data = [&](const uint8_t* b, size_t len, bool count_bytes = true) {
    if (len < sizeof(DataHead)) return;
    DataHead h {};
    std::memcpy(&h, b, sizeof(h));
    double late = age_late(h.ts);
    auto it = imports.find(h.id);
    if (it != imports.end()) {
      auto& imp = it->second;
      bool is_probe = imp.name.rfind("/lablink_probe_", 0) == 0;
      if (h.seq <= imp.last_seq) {
        // It was here before. Never twice, least of all a command.
        doubled_count++;
        if (!is_probe) unpub_count++;
      } else {
        if (!is_probe) gaps_count += (h.seq - imp.last_seq - 1);
        imp.last_seq = h.seq;
        // A big message is not late because it takes a while to pass.
        double rate = std::max(static_cast<double>(remote.at("rate_bps").whole()), 1e6);
        double extra = (here && len > 65536) ? std::min(5.0, static_cast<double>(len) * 8 / rate) : 0.0;
        if ((imp.latched && here) || late < STALE_S + extra) {
          if (deliver(imp, b + sizeof(DataHead), len - sizeof(DataHead))) {
            rx_count++;
            if (!is_probe) done_count++;
            if (here && ends_with(imp.name, "/_action/status")) imp.state.assign(b + sizeof(DataHead), b + len);
          } else if (!is_probe) {
            unpub_count++;
          }
        } else {
          late_count++;  // an old command is not a command
          if (!is_probe) unpub_count++;
        }
      }
    }
    if (count_bytes) {
      handled_bytes += len;
      ack_now();
    }
  };

  std::map<uint32_t, std::unique_ptr<Service>> services;
  std::map<std::string, rclcpp::Node::SharedPtr> mirrors;  // here: nodes whose parameters may be asked for
  std::map<uint32_t, std::pair<uint8_t, std::vector<uint8_t>>> parts;
  uint32_t next_service = 0;
  uint64_t last_call = 0;  // the robot: none is carried out twice
  size_t parts_bytes = 0;
  uint64_t next_call = 0, calls_read = 0, calls_done = 0, calls_lost = 0;
  std::unordered_set<uint64_t> unconfirmed;
  std::map<std::string, double> repeat;  // here: states of actions to say again, and when

  // Here: programs ask. An old call is not a call, wherever it waited.
  auto serve = [&](Service& s) {
    for (int k = 0; k < 20; ++k) {
      auto msg = s.t->request.make();
      rmw_service_info_t info {};
      if (rcl_take_request_with_info(&s.server, &info, msg.get()) != RCL_RET_OK) {
        rcl_reset_error();
        return;
      }
      calls_read++;
      struct timespec w {};
      clock_gettime(CLOCK_REALTIME, &w);
      double age = info.source_timestamp > 0 ? std::max(0.0, static_cast<double>(w.tv_sec) + static_cast<double>(w.tv_nsec) * 1e-9 - static_cast<double>(info.source_timestamp) * 1e-9) : 0.0;
      CallHead h {s.id, boot_clock() - age, ++next_call};
      std::vector<uint8_t> b(sizeof(h));
      std::memcpy(b.data(), &h, sizeof(h));
      while (s.open.size() >= MAX_CALLS) s.open.erase(s.open.begin());  // never answered
      if (age > STALE_S || !s.t->request.write(msg.get(), b) || !tx.put_service(SVC_CALL, b)) {
        calls_lost++;
        continue;
      }
      s.open[h.call] = info.request_id;
      unconfirmed.insert(h.call);
    }
  };
  // The robot: its servers answer.
  auto answers = [&](Service& s) {
    for (int k = 0; k < 20; ++k) {
      auto msg = s.t->answer.make();
      rmw_request_id_t id {};
      if (rcl_take_response(&s.client, &id, msg.get()) != RCL_RET_OK) {
        rcl_reset_error();
        return;
      }
      auto it = s.asked.find(id.sequence_number);
      if (it == s.asked.end()) continue;
      CallHead h {s.id, boot_clock(), it->second};
      s.asked.erase(it);
      std::vector<uint8_t> b(sizeof(h));
      std::memcpy(b.data(), &h, sizeof(h));
      if (s.t->answer.write(msg.get(), b)) tx.put_service(SVC_REPLY, b);
    }
  };
  auto service_frame = [&](uint8_t kind, const std::vector<uint8_t>& b) {
    if (b.size() < sizeof(CallHead)) return;
    CallHead h {};
    std::memcpy(&h, b.data(), sizeof(h));
    auto it = services.find(h.id);
    if (kind == SVC_CALL && !here) {
      bool ok = false;
      std::string owner;
      bool fresh = h.call > last_call;
      last_call = std::max(last_call, h.call);
      if (fresh && it != services.end() && permitted(it->second->name, owner) && age_late(h.ts) < STALE_S) {
        auto& s = *it->second;
        while (s.asked.size() >= MAX_CALLS) s.asked.erase(s.asked.begin());  // never answered
        auto msg = s.t->request.make();
        int64_t n = 0;
        if (s.t->request.read(b.data() + sizeof(h), b.size() - sizeof(h), msg.get())) {
          ok = rcl_send_request(&s.client, msg.get(), &n) == RCL_RET_OK;
          if (ok) s.asked[n] = h.call;
          else rcl_reset_error();
        }
      }
      DoneHead d {h.call, static_cast<uint8_t>(ok)};
      std::vector<uint8_t> r(sizeof(d));
      std::memcpy(r.data(), &d, sizeof(d));
      tx.put_control(SVC_DONE, std::move(r));
    } else if (kind == SVC_REPLY && here && it != services.end()) {
      auto& s = *it->second;
      auto who = s.open.find(h.call);
      if (who == s.open.end()) return;
      auto msg = s.t->answer.make();
      if (s.t->answer.read(b.data() + sizeof(h), b.size() - sizeof(h), msg.get()) &&
          rcl_send_response(&s.server, &who->second, msg.get()) != RCL_RET_OK) {
        rcl_reset_error();
      }
      s.open.erase(who);
      // Topics and answers take different ways here. A program that hears of a
      // goal's state before it was told that the goal is accepted forgets it, and
      // `ros2 action send_goal` then does not cancel on Ctrl-C. So once more,
      // when the answer had time to arrive.
      if (ends_with(s.name, "/_action/send_goal")) repeat[s.name.substr(0, s.name.size() - std::strlen("send_goal")) + "status"] = mono_clock() + 0.02;
    }
  };
  // The robot: what may be called and is there.
  auto scan_services = [&] {
    if (g_call.empty()) return;
    auto seen = node->get_service_names_and_types();
    for (auto it = services.begin(); it != services.end();) {
      bool up = false;
      if (rcl_service_server_is_available(it->second->handle(), &it->second->client, &up) != RCL_RET_OK) rcl_reset_error();
      if (up || (stalls.dazed() && seen.count(it->second->name))) {
        ++it;
        continue;
      }
      std::vector<uint8_t> b(4);
      std::memcpy(b.data(), &it->first, 4);
      tx.put_control(SVC_GONE, std::move(b));
      it = services.erase(it);
    }
    for (const auto& kv : seen) {
      std::string owner;
      if (services.size() >= MAX_SERVICES || kv.second.size() != 1 || !valid_name(kv.first) || !valid_service_type(kv.second[0])) continue;
      int k = permitted(kv.first, owner);
      if (!k || (k == 3 && kv.second[0].rfind("rcl_interfaces/srv/", 0) != 0)) continue;
      if (std::any_of(services.begin(), services.end(), [&](const auto& s) { return s.second->name == kv.first; })) continue;
      try {
        auto s = std::make_unique<Service>(node, ++next_service, kv.first, kv.second[0], false);
        bool up = false;
        if (rcl_service_server_is_available(s->handle(), &s->client, &up) != RCL_RET_OK) rcl_reset_error();
        if (!up) continue;  // next time
        std::string o = "[" + std::to_string(s->id) + "," + json_str(s->name) + "," + json_str(s->type) + "," +
                        json_str(layout(s->type + "_Request") + layout(s->type + "_Response")) + "]";
        tx.put_control(SVC_OFFER, std::vector<uint8_t>(o.begin(), o.end()));
        services[s->id] = std::move(s);
      } catch (const std::exception&) {
        if (skipped.size() < 50) skipped.insert(kv.second[0]);
      }
    }
  };
  std::map<uint32_t, Json> held;  // here: offers whose name is taken
  auto offered = [&](const Json& o) {
    if (o.arr.size() < 4 || o.arr[0].kind != Json::NUM || services.size() >= MAX_SERVICES) return;
    uint32_t id = static_cast<uint32_t>(o.arr[0].whole());
    const std::string &name = o.arr[1].str, &ty = o.arr[2].str;
    std::string owner;
    int k = valid_name(name) && valid_service_type(ty) ? permitted(name, owner) : 0;
    if (!k || services.count(id)) return;
    auto ours = layout(ty + "_Request") + layout(ty + "_Response");
    if (ours.size() == 32 && o.arr[3].str.size() == 32 && ours != o.arr[3].str) {
      if (differs.size() < 50) differs.insert(ty);
      return;
    }
    // One robot must not answer for another. The other one may end.
    if (node->get_service_names_and_types().count(name)) {
      conflicts.insert(name);
      if (held.size() < MAX_SERVICES) held[id] = o;
      return;
    }
    conflicts.erase(name);
    held.erase(id);
    try {
      auto on = node;
      if (k == 3) {
        // `ros2 param` looks for the node before it asks: one of its name.
        auto& m = mirrors[owner];
        if (!m) {
          auto cut = owner.rfind('/');
          rclcpp::NodeOptions x;
          x.enable_rosout(false).start_parameter_services(false).start_parameter_event_publisher(false).use_global_arguments(false);
          m = std::make_shared<rclcpp::Node>(owner.substr(cut + 1), cut ? owner.substr(0, cut) : "/", x);
        }
        on = m;
      }
      services[id] = std::make_unique<Service>(on, id, name, ty, true);
    } catch (const std::exception&) {
      if (skipped.size() < 50) skipped.insert(ty);
    }
  };

  auto process_inbox = [&] {
    while (true) {
      FrameKind kind = DATA;
      std::vector<uint8_t> b;
      {
        std::lock_guard<std::mutex> lk(inbox_mu);
        if (inbox.empty()) break;
        kind = inbox.front().first;
        b = std::move(inbox.front().second);
        inbox_bytes -= b.size();
        inbox.pop_front();
      }
      inbox_cv.notify_one();
      if (kind == HELLO) {
        peer_up = true;
        Json h;
        if (!JsonParser::parse(std::string(b.begin(), b.end()), h)) h = Json();
        auto caps = h.at("caps").strings();
        peer_runtime = h.at("runtime").str.substr(0, 40);
        peer_chunk_ack = caps.count("chunk_ack") > 0;
        tx.set_peer_caps(caps.count("chunk") > 0, caps.count("z") > 0, peer_chunk_ack);
      } else if (kind == PING && b.size() == 8) {
        double ts = 0.0;
        std::memcpy(&ts, b.data(), 8);
        age_late(ts);
        tx.put_control(PONG, std::move(b));
      } else if (kind == PONG && b.size() == 8) {
        double ts = 0.0;
        std::memcpy(&ts, b.data(), 8);
        rtt_ms = static_cast<int>((boot_clock() - ts) * 1000.0);
      } else if (kind == ACK && b.size() == 24) {
        uint64_t tot = 0, dn = 0, ref = 0;
        std::memcpy(&tot, b.data(), 8);
        std::memcpy(&dn, b.data() + 8, 8);
        std::memcpy(&ref, b.data() + 16, 8);
        tx.on_ack(tot, dn, ref);
      } else if (kind == OFFER) {
        Json o;
        if (!JsonParser::parse(std::string(b.begin(), b.end()), o) || o.arr.size() < 5 || o.arr[0].kind != Json::NUM) continue;
        uint32_t id = static_cast<uint32_t>(o.arr[0].whole());
        const std::string &name = o.arr[1].str, &ty = o.arr[2].str;
        bool be = o.arr[3].truth(), tl = o.arr[4].truth();
        // The other machine's names are only names: checked like input.
        bool known = std::any_of(imports.begin(), imports.end(), [&](const auto& kv) { return kv.second.name == name; });
        if (known || imports.size() >= MAX_TOPICS || imports.count(id) || !valid_name(name) || !valid_type(ty) ||
            !is_carried(name, !here, send_set)) {
          continue;
        }
        if (o.arr.size() > 5 && !o.arr[5].str.empty()) {
          auto ours = layout(ty);
          if (!ours.empty() && ours != o.arr[5].str) {
            if (differs.size() < 50) differs.insert(ty);
            continue;
          }
        }
        try {
          auto pub = node->create_generic_publisher(name, ty, make_qos(be, tl, 10));
          imports[id] = {name, pub, false, tl, 0, ty, nullptr, be};
        } catch (const std::exception&) {
          if (skipped.size() < 50) skipped.insert(ty);
        }
      } else if (kind == SVC_OFFER && here) {
        Json o;
        if (JsonParser::parse(std::string(b.begin(), b.end()), o)) offered(o);
      } else if (kind == SVC_GONE && here && b.size() == 4) {
        uint32_t id = 0;
        std::memcpy(&id, b.data(), 4);
        if (auto h = held.find(id); h != held.end()) {
          conflicts.erase(h->second.arr[1].str);
          held.erase(h);
        }
        services.erase(id);
        for (auto m = mirrors.begin(); m != mirrors.end();) {
          bool used = std::any_of(services.begin(), services.end(), [&](const auto& s) { return s.second->node == m->second; });
          m = used ? std::next(m) : mirrors.erase(m);
        }
      } else if (kind == SVC_DONE && here && b.size() == sizeof(DoneHead)) {
        DoneHead d {};
        std::memcpy(&d, b.data(), sizeof(d));
        if (unconfirmed.erase(d.call)) (d.ok ? calls_done : calls_lost)++;
        // Refused: no answer will come.
        for (auto& kv : services) {
          if (!d.ok) kv.second->open.erase(d.call);
        }
      } else if (kind == SVC_PART && b.size() >= sizeof(PartHead)) {
        PartHead h {};
        std::memcpy(&h, b.data(), sizeof(h));
        handled_bytes += b.size();
        ack_now();
        if (h.total > MAX_FRAME) die("oversized frame");
        if ((parts.size() > 8 && !parts.count(h.mid)) || parts_bytes + b.size() > MAX_SVC_QUEUE) {
          parts.clear();
          parts_bytes = 0;
        }
        parts_bytes += b.size();
        auto& p = parts[h.mid];
        p.first = h.kind;
        p.second.insert(p.second.end(), b.begin() + sizeof(h), b.end());
        auto drop = [&] {
          parts.erase(h.mid);
          if (parts.empty()) parts_bytes = 0;
        };
        if (p.second.size() > h.total) {
          drop();
        } else if (h.last) {
          auto whole = std::move(p);
          drop();
          if (whole.second.size() == h.total) service_frame(whole.first, whole.second);
        }
      } else if (kind == MISSING && here) {
        Json m;
        if (JsonParser::parse(std::string(b.begin(), b.end()), m)) theirs = std::move(m);
      } else if (kind == LOAD && here) {
        Json r;
        if (JsonParser::parse(std::string(b.begin(), b.end()), r)) remote = std::move(r);
      } else if (kind == GONE && b.size() == 4) {
        uint32_t id = 0;
        std::memcpy(&id, b.data(), 4);
        // A publisher that is destroyed takes with it what its subscribers
        // have not read yet, its last message above all.
        if (auto it = imports.find(id); it != imports.end()) {
          leaving.push_back({mono_clock() + LINGER_S, it->second.pub});
          imports.erase(it);
        }
      } else if ((kind == WANT || kind == UNWANT) && b.size() == 4) {
        uint32_t id = 0;
        std::memcpy(&id, b.data(), 4);
        bool on = (kind == WANT);
        for (auto& kv : offers) {
          auto& o = kv.second;
          if (o.id != id) continue;
          if (on && !o.sub) {
            if (probe(kv.first)) tx.mark_probe(id);
            // Latched means "for whoever comes later". For the robot it means
            // nothing: `ros2 topic pub` latches every command, and an old one
            // must neither be sent late nor again after a restart.
            bool latched = o.tl && !here;
            bool be = o.be;
            auto ledger = std::make_shared<Ledger>();
            try {
              auto lib = rclcpp::get_typesupport_library(o.type, "rosidl_typesupport_cpp");
              o.sub = std::make_shared<Subscription>(
                  *node, lib, kv.first, o.type, make_qos(be, latched, latched ? 10 : big_type(o.type) ? DEPTH_BIG : DEPTH),
                  [&tx, &read_wire, id, latched, be, here, ledger](const rcl_serialized_message_t& m, const rmw_message_info_t& i) {
                    read_wire();
                    ledger->take(i);
                    double age = 0.0;
                    if (here && !latched && i.source_timestamp > 0) {
                      // Published on this computer, so by this clock. An old
                      // command is not a command, wherever it waited.
                      struct timespec w {};
                      clock_gettime(CLOCK_REALTIME, &w);
                      age = std::max(0.0, static_cast<double>(w.tv_sec) + static_cast<double>(w.tv_nsec) * 1e-9 -
                                              static_cast<double>(i.source_timestamp) * 1e-9);
                      if (age > STALE_S) {
                        tx.refuse(id);
                        return;
                      }
                    }
                    tx.enqueue_message(id, m.buffer, m.buffer_length, latched, age, be);
                  },
                  [ledger](uint64_t n) { ledger->told += n; });
              node->get_node_topics_interface()->add_subscription(o.sub, nullptr);
              o.ledger = ledger;
              know(o, node->get_publishers_info_by_topic(kv.first));
            } catch (const std::exception&) {
              o.sub.reset();
              if (skipped.size() < 50) skipped.insert(o.type);
            }
          } else if (!on && o.sub) {
            finish(kv.first, o, false);
            tx.forget(id, false);
          }
        }
      } else if (kind == DATA) {
        handle_data(b.data(), b.size());
      } else if (kind == DATA_Z) {
        std::vector<uint8_t> raw;
        if (zlib_decompress_bounded(b.data(), b.size(), raw)) {
          handle_data(raw.data(), raw.size());
        }
      } else if (kind == CHUNK && b.size() >= sizeof(ChunkHead)) {
        ChunkHead ch {};
        std::memcpy(&ch, b.data(), sizeof(ch));
        if (ch.total > MAX_FRAME) die("oversized frame");
        size_t chunk_payload = b.size() - sizeof(ChunkHead);
        if (peer_chunk_ack) {
          handled_bytes += chunk_payload;
          ack_now();
        }
        if (ch.flags & 1) {
          if (chunks.size() > 16) chunks.clear();
          chunks[ch.mid] = {{}, ch.total, (ch.flags & 4) != 0};
          chunks[ch.mid].data.reserve(std::min<size_t>(ch.total, MAX_CHUNK_RESERVE));
        }
        auto it = chunks.find(ch.mid);
        if (it != chunks.end()) {
          it->second.data.insert(it->second.data.end(), b.begin() + sizeof(ch), b.end());
          if (it->second.data.size() > it->second.total) {
            chunks.erase(it);
          } else if (ch.flags & 2) {
            auto c = std::move(it->second);
            chunks.erase(it);
            if (c.data.size() == c.total) {
              if (c.compressed) {
                std::vector<uint8_t> raw;
                if (zlib_decompress_bounded(c.data.data(), c.data.size(), raw)) {
                  handle_data(raw.data(), raw.size(), !peer_chunk_ack);
                }
              } else {
                handle_data(c.data.data(), c.data.size(), !peer_chunk_ack);
              }
            }
          }
        }
      }
    }
  };

  auto scan = [&] {
    read_wire();
    auto topics = node->get_topic_names_and_types();
    std::map<std::string, std::string> now;
    for (const auto& kv : topics) {
      if (kv.second.size() == 1 && valid_name(kv.first) && valid_type(kv.second[0]) && is_carried(kv.first, here, send_set)) {
        now[kv.first] = kv.second[0];
      }
    }
    for (auto it = offers.begin(); it != offers.end();) {
      auto& o = it->second;
      auto infos = node->get_publishers_info_by_topic(it->first);
      bool conflict = false, be = false, tl = true;
      for (const auto& i : infos) {
        if (i.node_name().rfind("_lablink_relay_", 0) == 0) conflict = true;
        be = be || i.qos_profile().reliability() == rclcpp::ReliabilityPolicy::BestEffort;
        tl = tl && i.qos_profile().durability() == rclcpp::DurabilityPolicy::TransientLocal;
      }
      if (conflict) conflicts.insert(it->first);
      else conflicts.erase(it->first);
      know(o, infos);
      if (o.ledger) o.ledger->settle(false);
      bool gone = !now.count(it->first) || infos.empty();
      // DDS lost sight of everybody while this program stood still.
      bool keep = gone && !conflict && stalls.dazed();
      // Who publishes now offers something else than was passed on: a node
      // with less has joined, or one was started anew with other settings.
      bool less = !infos.empty() && (be != o.be || tl != o.tl);
      // Its last message may still be on the way; but do not wait for ever.
      if (!keep && !conflict && (gone || less) && tx.waiting(o.id) && ++o.tries <= 3) keep = true;
      if (keep || !(gone || conflict || less)) {
        ++it;
        continue;
      }
      if (less && !gone && o.sub && !probe(it->first)) closed.unsure++;  // what the new one has sent until now
      uint32_t id = o.id;
      finish(it->first, o);
      tx.withdraw(id);
      it = offers.erase(it);
    }
    for (const auto& kv : now) {
      if (offers.count(kv.first) || offers.size() >= MAX_TOPICS) continue;
      auto infos = node->get_publishers_info_by_topic(kv.first);
      bool conflict = false;
      bool be = false, tl = true;
      for (const auto& i : infos) {
        if (i.node_name().rfind("_lablink_relay_", 0) == 0) conflict = true;
        if (i.qos_profile().reliability() == rclcpp::ReliabilityPolicy::BestEffort) be = true;
        if (i.qos_profile().durability() != rclcpp::DurabilityPolicy::TransientLocal) tl = false;
      }
      if (conflict) conflicts.insert(kv.first);
      else conflicts.erase(kv.first);
      if (infos.empty() || conflict) continue;
      try {
        rclcpp::get_typesupport_library(kv.second, "rosidl_typesupport_cpp");
      } catch (const std::exception&) {
        if (skipped.size() < 50) skipped.insert(kv.second);
        continue;
      }
      uint32_t id = ++next_id;
      offers[kv.first] = {id, kv.second, be, tl, nullptr, nullptr, 0};
      std::ostringstream os;
      os << "[" << id << ",\"" << kv.first << "\",\"" << kv.second << "\","
         << (be ? "true" : "false") << "," << (tl ? "true" : "false") << ",\"" << layout(kv.second) << "\"]";
      auto s = os.str();
      tx.offer(std::vector<uint8_t>(s.begin(), s.end()));
    }
  };

  auto demand = [&] {
    for (auto& kv : imports) {
      bool w = kv.second.pub->get_subscription_count() > 0;
      if (w != kv.second.wanted && (w || !stalls.dazed())) {
        kv.second.wanted = w;
        std::vector<uint8_t> b(4);
        std::memcpy(b.data(), &kv.first, 4);
        tx.put_control(w ? WANT : UNWANT, std::move(b));
        // From here on this end hears nothing new. What it kept for whoever
        // comes later would be an old map; the robot's end asks for the
        // current one then.
        if (!w && kv.second.latched) {
          auto& x = kv.second;
          x.pub = node->create_generic_publisher(x.name, x.type, make_qos(x.be, true, 10));
        }
      }
    }
  };

  auto list = [](const auto& v, size_t max) {
    std::string o = "[";
    size_t n = 0;
    for (const auto& x : v) {
      if (n >= max) break;
      o += (n++ ? "," : "") + json_str(x);
    }
    return o + "]";
  };
  // By name, as the robot's end reported it; nothing of it is taken as it is.
  auto named = [](const Json& v) {
    std::string o = "{";
    size_t n = 0;
    for (const auto& kv : v.obj) {
      if (n >= 5 || !valid_name(kv.first)) continue;
      o += (n++ ? "," : "") + json_str(kv.first) + ":" + std::to_string(kv.second.whole());
    }
    return o + "}";
  };
  uint64_t was_late = 0;
  auto stats = [&] {
    auto st = tx.snapshot();
    Ledger t = tally();
    auto far = [&](const char* k) { return remote.at(k).whole(); };
    size_t active = 0;
    for (const auto& kv : imports) active += kv.second.wanted;
    uint64_t known = st.confirmed + st.lost + st.refused;
    uint64_t unwanted = std::min(far("unwanted"), gaps_count);
    uint64_t link = std::max(far("dropped"), gaps_count - unwanted);
    std::vector<std::string> open, missing, problems, other(differs.begin(), differs.end());
    for (const auto& x : remote.at("differs").arr) {
      if ((valid_type(x.str) || valid_service_type(x.str)) && !differs.count(x.str)) other.push_back(x.str);
    }
    if (auto u = uncounted(t); !u.empty()) open.push_back("here: " + u);
    if (auto& u = remote.at("uncounted").str; !u.empty()) open.push_back("robot: " + u.substr(0, 200));
    if (!no_memory.empty()) {
      open.push_back("here: " + no_memory);
      problems.push_back(no_memory);
    }
    for (const auto& x : theirs.arr) {
      if (valid_type(x.str) || valid_service_type(x.str)) missing.push_back(x.str);
    }
    for (const auto& x : remote.at("problems").arr) problems.push_back(x.str.substr(0, 200));
    std::ostringstream o;
    o << "\n@@relay {\"runtime\":\"native-cpp\",\"robot_runtime\":" << (peer_runtime.empty() ? "null" : json_str(peer_runtime))
      << ",\"up\":" << (peer_up ? "true" : "false") << ",\"rtt_ms\":" << (rtt_ms >= 0 ? std::to_string(rtt_ms) : "null")
      << ",\"topics\":" << imports.size() << ",\"active\":" << active << ",\"messages_in\":" << rx_count
      << ",\"messages_out\":" << st.messages << ",\"bytes_in\":" << rx_bytes.load() << ",\"bytes_out\":" << st.bytes
      << ",\"delivered\":" << done_count + st.confirmed
      // Both directions together, but for what is said about commands: those
      // are the messages from here to the robot.
      << ",\"dropped\":" << st.lost + st.refused + t.lost() + unpub_count + link + far("lost")
      << ",\"lost_before\":" << t.lost() + far("lost") << ",\"lost_link\":" << st.lost + link << ",\"lost_late\":" << late_count
      << ",\"delayed\":" << far("delayed") << ",\"reordered\":" << t.reordered + far("reordered")
      << ",\"duplicates\":" << doubled_count + t.doubled + far("doubled") << ",\"unknown\":" << t.unsure + far("unsure")
      << ",\"services\":" << services.size()
              << ",\"commands_read\":" << st.read + calls_read << ",\"commands_confirmed\":" << st.confirmed + calls_done
      << ",\"commands_lost\":" << st.lost + st.refused + t.lost() + calls_lost << ",\"commands_pending\":" << (st.read > known ? st.read - known : 0) + unconfirmed.size()
      << ",\"commands_unknown\":" << t.unsure << ",\"uncounted\":" << list(open, 4) << ",\"open\":" << waiting + far("open")
      << ",\"silent_ms\":" << static_cast<uint64_t>(std::max(0.0, mono_clock() - last_rx.load()) * 1000)
      << ",\"rate_bps\":" << far("rate_bps") << ",\"link_full\":" << (remote.at("full").truth() || late_count > was_late ? "true" : "false")
      << ",\"thinned\":" << far("thinned") << ",\"unsupported\":" << list(problems, 3)
      << ",\"dropped_by\":" << named(remote.at("dropped_by")) << ",\"traffic_bps\":" << named(remote.at("traffic_bps"))
      << ",\"missing_types\":" << list(skipped, 10) << ",\"missing_on_robot\":" << list(missing, 10)
      << ",\"different_types\":" << list(other, 10) << ",\"conflicts\":" << list(conflicts, 10) << "}\n";
    std::fputs(o.str().c_str(), stderr);
    std::fflush(stderr);
    was_late = late_count;
  };
  if (here) {
    g_last_words = [&] {
      if (peer_up) stats();
    };
  }

  g_close = [&] {
    services.clear();
    mirrors.clear();
    leaving.clear();
    imports.clear();
    offers.clear();
    writers.clear();
    node.reset();
    rclcpp::shutdown();
  };

  uint64_t busy_seen = 0;
  double busy_at = -1e9;
  // The robot's report for the other end: at most one control frame.
  auto report = [&] {
    std::map<uint32_t, std::string> names;
    std::map<uint32_t, uint64_t> before;
    for (const auto& kv : offers) {
      names[kv.second.id] = kv.first;
      if (kv.second.ledger) before[kv.second.id] = kv.second.ledger->lost();
    }
    Ledger t = tally();
    double now = mono_clock();
    if (t.lost() > busy_seen) busy_at = now;
    busy_seen = t.lost();
    std::string s = "{" + tx.load(names, before) + ",\"unpublished\":" + std::to_string(unpub_count) + ",\"thinned\":0,\"uncounted\":" +
                    json_str(uncounted(t)) + ",\"open\":" + std::to_string(waiting) + ",\"lost\":" + std::to_string(t.lost()) + ",\"unsure\":" + std::to_string(t.unsure) +
                    ",\"delayed\":0,\"reordered\":" + std::to_string(t.reordered) + ",\"doubled\":" + std::to_string(t.doubled) + ",\"problems\":[" +
                    (now - busy_at < 60 ? json_str("messages were lost before LabLink could read them: that computer is too busy at times, or its own network loses them") : "") +
                    "],\"differs\":" + list(differs, 10) + "}";
    if (s.size() <= 4096) tx.put_control(LOAD, std::vector<uint8_t>(s.begin(), s.end()));
    std::string m = list(skipped, 10);
    if (m != said_missing && m.size() <= 4096) {
      said_missing = m;
      tx.put_control(MISSING, std::vector<uint8_t>(m.begin(), m.end()));
    }
  };

  // On the heap: it holds on to the context, and nothing after the loop ends it.
  auto turn = std::make_unique<rclcpp::executors::SingleThreadedExecutor>();
  auto& ex = *turn;
  ex.add_node(node);
  g_close = [&, orderly = std::move(g_close)] {
    ex.remove_node(node);
    turn.reset();
    orderly();
  };
  double t_held = 0.0, t_scan = 0.0, t_beat = 0.0, t_want = 0.0, t_stat = 0.0, t_load = 0.0;
  bool told_up = false;
  // Where the system does not end this program with its parent.
  auto parent = cfg.at("parent").kind == Json::NUM ? static_cast<pid_t>(cfg.at("parent").num) : 0;

  while (rclcpp::ok()) {
    stalls.look();
    // Until nothing waits: one message of a topic for each turn would be too
    // few for a joint state at 1 kHz.
    ex.spin_all(std::chrono::milliseconds(5));
    process_inbox();
    for (auto& kv : services) here ? serve(*kv.second) : answers(*kv.second);
    ack_now();
    end_if_asked();
    double now = mono_clock();
    for (auto r = repeat.begin(); r != repeat.end();) {
      if (now < r->second) {
        ++r;
        continue;
      }
      for (auto& kv : imports) {
        auto& i = kv.second;
        if (i.name == r->first && i.pub && !i.state.empty()) deliver(i, i.state.data(), i.state.size());
      }
      r = repeat.erase(r);
    }
    while (!leaving.empty() && (now > leaving.front().first || leaving.size() > MAX_TOPICS)) leaving.pop_front();
    if (parent > 0 && getppid() != parent) die("LabLink ended");
    if (now - last_rx.load(std::memory_order_relaxed) > dead_s) {
      die("no sign of the other end");
    }
    if (now - t_beat >= 1.0) {
      t_beat = now;
      double bts = boot_clock();
      std::vector<uint8_t> b(8);
      std::memcpy(b.data(), &bts, 8);
      tx.put_control(PING, std::move(b));
    }
    if (now - t_scan >= 0.25) {
      t_scan = now;
      scan();
      if (!here) scan_services();
    }
    if (here && !held.empty() && now - t_held >= 1.0) {
      t_held = now;
      for (const auto& kv : std::map<uint32_t, Json>(held)) offered(kv.second);
    }
    if (now - t_want >= 0.1) {
      t_want = now;
      demand();
    }
    if (!here && now - t_load >= 2.0) {
      t_load = now;
      report();
    }
    if (here && (now - t_stat >= 1.0 || peer_up != told_up)) {
      t_stat = now;
      told_up = peer_up;
      stats();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  // Exit without destroying the Sender's thread or what the reader refers to.
  die("stopped", 0);
}
