// Receives topics as serialized messages with the QoS their publishers offer
// and reports, for a window, what arrived: count, bytes, time from the stamp
// the robot wrote to arrival, and the longest gap. One JSON object. The
// window begins at the time AT (epoch seconds), the same for all clients of a
// run; what comes earlier is not counted. "late": started after AT.
//
// LLCAMP_DEPTH: its queue, 10 as in most programs. With LLCAMP_TRACE set it first prints a line for every message: "M topic
// length fnv1a-64-of-the-bytes time-received-ns time-published-ns" (the last
// as its publisher here, a relay for example, stamped it).
//
//   consumer AT SECONDS TOPIC=TYPE[:stamped][:be] ...
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <rclcpp/rclcpp.hpp>
#include <rclcpp/generic_subscription.hpp>
#include <rclcpp/wait_set.hpp>
using Sys = std::chrono::system_clock;

struct Sub { std::string name; bool stamped = false; rclcpp::SubscriptionBase::SharedPtr sub; uint64_t n = 0, bytes = 0; double last = 0, gap = 0, first = 0; std::vector<float> ms; struct Rec { uint32_t len; uint64_t hash; int64_t t, src; }; std::vector<Rec> trace; };

int main(int argc, char** argv) {
  auto args = rclcpp::init_and_remove_ros_arguments(argc, argv);
  double at = std::stod(args.at(1)), window = std::stod(args.at(2));
  auto node = std::make_shared<rclcpp::Node>("client_consumer", rclcpp::NodeOptions().start_parameter_services(false).start_parameter_event_publisher(false).enable_rosout(false));
  auto group = node->create_callback_group(rclcpp::CallbackGroupType::MutuallyExclusive, false);
  std::vector<Sub> subs; rclcpp::WaitSet ws;
  for (size_t i = 3; i < args.size(); i++) {
    auto& a = args[i]; auto e = a.find('='); auto c = a.find(':', e); Sub s; s.name = a.substr(0, e);
    std::string type = a.substr(e + 1, c == std::string::npos ? c : c - e - 1), opt = c == std::string::npos ? "" : a.substr(c);
    s.stamped = opt.find("stamped") != std::string::npos;
    auto q = rclcpp::QoS(std::getenv("LLCAMP_DEPTH") ? std::stoul(std::getenv("LLCAMP_DEPTH")) : 10); if (opt.find(":be") != std::string::npos) q.best_effort();
    rclcpp::SubscriptionOptions o; o.callback_group = group;
    s.sub = node->create_generic_subscription(s.name, type, q, [](std::shared_ptr<rclcpp::SerializedMessage>) {}, o);
    ws.add_subscription(s.sub); subs.push_back(std::move(s));
  }
  auto now = [] { return std::chrono::duration<double>(Sys::now().time_since_epoch()).count(); };
  const bool trace = std::getenv("LLCAMP_TRACE"); bool late = now() > at; double end = at + window; rclcpp::SerializedMessage m;
  while (rclcpp::ok() && now() < end) {
    ws.wait(std::chrono::milliseconds(100));
    for (auto& s : subs) {
      rclcpp::MessageInfo info;
      while (s.sub->take_serialized(m, info)) {
        double t = now(); if (t > end) break;  // never drain for ever
        if (t < at) continue;
        auto& r = m.get_rcl_serialized_message(); s.n++; s.bytes += r.buffer_length;
        if (trace) { uint64_t h = 1469598103934665603ull; for (size_t k = 0; k < r.buffer_length; k++) h = (h ^ r.buffer[k]) * 1099511628211ull; s.trace.push_back({uint32_t(r.buffer_length), h, int64_t(t * 1e9), int64_t(info.get_rmw_message_info().source_timestamp)}); }
        if (s.last) s.gap = std::max(s.gap, t - s.last); else s.first = t;
        s.last = t;
        if (s.stamped && r.buffer_length >= 12) { int32_t a; uint32_t b; std::memcpy(&a, r.buffer + 4, 4); std::memcpy(&b, r.buffer + 8, 4); s.ms.push_back(float((t - (a + b * 1e-9)) * 1e3)); }
      }
    }
  }
  for (auto& s : subs) for (auto& x : s.trace) std::printf("M %s %u %016lx %ld %ld\n", s.name.c_str(), x.len, (unsigned long)x.hash, long(x.t), long(x.src));
  std::printf("{\"start\":%.3f,\"end\":%.3f,\"late\":%s,\"topics\":{", at, end, late ? "true" : "false"); const char* sep = "";
  for (auto& s : subs) {
    std::sort(s.ms.begin(), s.ms.end()); auto p = [&](double q) { return s.ms.empty() ? -1.f : s.ms[std::min(s.ms.size() - 1, size_t(q * s.ms.size()))]; };
    std::printf("%s\"%s\":{\"n\":%lu,\"bytes\":%lu,\"first\":%.3f,\"last\":%.3f,\"gap_ms\":%.1f,\"p50\":%.2f,\"p95\":%.2f,\"p99\":%.2f}", sep, s.name.c_str(), s.n, s.bytes, s.first, s.last, s.gap * 1e3, p(.5), p(.95), p(.99)); sep = ",";
  }
  std::printf("}}\n"); std::fflush(stdout); std::_Exit(0);
}
