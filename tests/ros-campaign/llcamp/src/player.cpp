// Replays a clip made by extract.py: recorded serialized messages, with the
// recorded timing and the QoS they were offered with. The clip can only hold
// the sensor topics extract.py allows; this program refuses anything else, so
// a recorded command can never be published again.
//
//   player CLIP [--rate TOPIC=HZ ...] [--only TOPIC,...] [--keep LOG]
//
// Header stamps (the first eight bytes after the encapsulation in the types
// listed in the clip as stamped) become the time the message was due, so that
// a client measures the whole way, a publisher that falls behind included. --rate repeats a topic's own recorded
// frames at another rate. Prints {"t":..., "tx":{topic: published},
// "due":{topic: what the recorded rate asks for by now}} every second.
// --split TOPIC: two publishers share it, one for the messages as long as the
// first one, one for the others (/tf: odometry and localization).
// --keep: every byte as recorded, stamps included; LOG gets a line "topic
// number-in-the-clip loop time-published-ns publisher" for each message instead.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <rclcpp/rclcpp.hpp>
#include <rclcpp/generic_publisher.hpp>
#include <thread>
using Clock = std::chrono::steady_clock;

struct Topic {
  std::string name, type;
  bool reliable, transient, stamped;
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> msgs;  // offset ns, CDR
  rclcpp::GenericPublisher::SharedPtr pub, second;
  size_t next = 0;
  uint64_t loops = 0, sent = 0;
  double hz = 0;
  size_t length = 0;
};

template <class T> static T rd(std::istream& f) { T v; f.read(reinterpret_cast<char*>(&v), sizeof v); if (!f) throw std::runtime_error("short clip"); return v; }
static std::string rs(std::istream& f) { std::string s(rd<uint32_t>(f), 0); f.read(s.data(), s.size()); return s; }

int main(int argc, char** argv) {
  auto args = rclcpp::init_and_remove_ros_arguments(argc, argv);
  std::map<std::string, double> rates; std::string only, split; FILE* log = nullptr;
  for (size_t i = 2; i + 1 < args.size(); i += 2) {
    if (args[i] == "--rate") { auto e = args[i + 1].find('='); rates[args[i + 1].substr(0, e)] = std::stod(args[i + 1].substr(e + 1)); }
    else if (args[i] == "--keep") log = std::fopen(args[i + 1].c_str(), "w");
    else if (args[i] == "--split") split = args[i + 1];
    else if (args[i] == "--only") only = "," + args[i + 1] + ",";
  }
  std::ifstream f(args.at(1), std::ios::binary);
  if (rs(f) != "LLCLIP1") throw std::runtime_error("not a clip");
  uint64_t length = rd<uint64_t>(f);
  std::vector<Topic> topics(rd<uint32_t>(f));
  auto node = std::make_shared<rclcpp::Node>("robot_replay");
  for (auto& t : topics) {
    t.name = rs(f); t.type = rs(f);
    t.reliable = rd<uint8_t>(f); t.transient = rd<uint8_t>(f); t.stamped = rd<uint8_t>(f);
    if (t.name.find("cmd") != std::string::npos || t.name.find("request") != std::string::npos || t.name.find("lowcmd") != std::string::npos)
      throw std::runtime_error("refusing a command topic: " + t.name);
    uint32_t n = rd<uint32_t>(f); t.msgs.reserve(n);
    for (uint32_t i = 0; i < n; i++) { uint64_t at = rd<uint64_t>(f); std::vector<uint8_t> b(rd<uint32_t>(f)); f.read(reinterpret_cast<char*>(b.data()), b.size()); t.msgs.emplace_back(at, std::move(b)); }
    if (!only.empty() && only.find("," + t.name + ",") == std::string::npos) { t.msgs.clear(); continue; }
    if (rates.count(t.name)) { t.hz = rates[t.name]; if (t.hz <= 0) { t.msgs.clear(); continue; } }
    auto q = rclcpp::QoS(10); t.reliable ? q.reliable() : q.best_effort(); t.transient ? q.transient_local() : q.durability_volatile();
    t.pub = node->create_generic_publisher(t.name, t.type, q);
    if (t.name == split) t.second = node->create_generic_publisher(t.name, t.type, q);
  }
  std::thread spin([&] { rclcpp::spin(node); });
  auto start = Clock::now(); auto report = start; auto wall = std::chrono::system_clock::now().time_since_epoch().count();
  auto owed = [&](const Topic& t, uint64_t ns) -> uint64_t {
    if (t.msgs.empty()) return 0;
    if (t.hz > 0) return uint64_t(ns * 1e-9 * t.hz) + 1;
    auto it = std::upper_bound(t.msgs.begin(), t.msgs.end(), ns % length, [](uint64_t v, const auto& x) { return v < x.first; });
    return ns / length * t.msgs.size() + (it - t.msgs.begin());
  };
  auto due = [&](const Topic& t) -> uint64_t {
    if (t.hz > 0) return uint64_t((t.loops * t.msgs.size() + t.next) / t.hz * 1e9);
    return t.loops * length + t.msgs[t.next].first;
  };
  rclcpp::SerializedMessage m;
  while (rclcpp::ok()) {
    Topic* first = nullptr; uint64_t when = UINT64_MAX;
    for (auto& t : topics) if (!t.msgs.empty()) { auto d = due(t); if (d < when) { when = d; first = &t; } }
    auto at = start + std::chrono::nanoseconds(std::min<uint64_t>(when, UINT64_MAX / 4));
    if (at - report > std::chrono::seconds(1) || !first) {
      std::this_thread::sleep_until(report + std::chrono::seconds(1)); report += std::chrono::seconds(1);
      std::printf("{\"t\":%.3f,\"tx\":{", std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count());
      const char* sep = ""; for (auto& t : topics) if (t.pub) { std::printf("%s\"%s\":%lu", sep, t.name.c_str(), t.sent); sep = ","; }
      uint64_t ns = std::chrono::nanoseconds(Clock::now() - start).count();
      std::printf("},\"due\":{"); sep = ""; for (auto& t : topics) if (t.pub) { std::printf("%s\"%s\":%lu", sep, t.name.c_str(), owed(t, ns)); sep = ","; }
      std::printf("}}\n"); std::fflush(stdout); if (log) std::fflush(log);
      if (!first) continue;
    }
    std::this_thread::sleep_until(at);
    auto& b = first->msgs[first->next].second; auto& r = m.get_rcl_serialized_message();
    m.reserve(b.size()); std::memcpy(r.buffer, b.data(), b.size()); r.buffer_length = b.size();
    if (first->stamped && b.size() >= 12 && !log) {
      auto ns = wall + int64_t(when); int32_t s = ns / 1000000000; uint32_t n = ns % 1000000000;
      std::memcpy(r.buffer + 4, &s, 4); std::memcpy(r.buffer + 8, &n, 4);
    }
    // The recorded SportModeState is longer than its definition (the GO2's
    // firmware appends fields). Fast DDS refuses that: find the length once.
    if (first->length) r.buffer_length = std::min(r.buffer_length, first->length);
    bool other = first->second && b.size() != first->msgs[0].second.size(); auto& to = other ? first->second : first->pub;
    if (log) std::fprintf(log, "%s %zu %lu %ld %d\n", first->name.c_str(), first->next, first->loops, long(std::chrono::system_clock::now().time_since_epoch().count()), int(other));
    for (;;) {
      try { to->publish(m); break; } catch (const rclcpp::exceptions::RCLError&) { if (r.buffer_length < 16 || !rclcpp::ok()) throw; r.buffer_length -= 4; first->length = r.buffer_length; }
    }
    first->sent++;
    if (++first->next == first->msgs.size()) { first->next = 0; first->loops++; }
  }
  rclcpp::shutdown(); spin.join();
}
