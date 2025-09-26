#include "flow_tracker.hpp"
#include "live_capture.hpp"
#include "metrics_exporter.hpp"
#include "packet_parser.hpp"
#include "pcap_reader.hpp"
#include "rule_cache.hpp"
#include "synthetic_feed.hpp"
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

firewall::LiveCapture* g_active_capture = nullptr;

void handle_signal(int /*sig*/) {
  if (g_active_capture) {
    g_active_capture->request_stop();
  }
}

uint64_t now_ms() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

} // namespace

int main(int argc, char* argv[]) {
  std::string mode = "demo";
  std::string iface;
  std::string pcap_path;
  std::string blocklist_path;
  size_t max_packets = 0;
  bool json_output = true;
  std::string metrics_format = "none";

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--help" || arg == "-h") {
      std::cout << "Usage: firewall_capture [--mode demo|pcap|live] [--iface eth0] "
                   "[--pcap file.pcap] [--blocklist ips.txt] [--max-packets N] "
                   "[--json|--text] [--metrics-format none|json|prom] [--self-test]\n";
      return 0;
    } else if (arg == "--self-test") {
      auto batch = firewall::generate_demo_batch();
      firewall::PacketMeta probe{};
      if (batch.empty() || !firewall::parse_ethernet_ipv4_packet(batch[0].data(), batch[0].size(), 1000, probe)) {
        return 2;
      }
      std::cout << "{\"status\":\"ok\",\"parser\":\"ready\"}\n";
      return 0;
    } else if (arg == "--mode" && i + 1 < argc) mode = argv[++i];
    else if (arg == "--iface" && i + 1 < argc) iface = argv[++i];
    else if (arg == "--pcap" && i + 1 < argc) pcap_path = argv[++i];
    else if (arg == "--blocklist" && i + 1 < argc) blocklist_path = argv[++i];
    else if (arg == "--max-packets" && i + 1 < argc) max_packets = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
    else if (arg == "--metrics-format" && i + 1 < argc) metrics_format = argv[++i];
    else if (arg == "--text") json_output = false;
    else if (arg == "--json") json_output = true;
  }

  firewall::RuleCache cache;
  cache.block_port(23); // Block legacy Telnet by default
  if (!blocklist_path.empty()) {
    cache.load_blocklist_file(blocklist_path);
  }

  firewall::FlowTracker tracker(10000);
  firewall::EngineStats stats{};

  auto handle_frame = [&](const uint8_t* data, size_t len, uint64_t ts_ms) -> bool {
    firewall::PacketMeta meta{};
    if (!firewall::parse_ethernet_ipv4_packet(data, len, ts_ms, meta)) {
      ++stats.malformed_packets;
      return true;
    }

    ++stats.total_packets;
    stats.total_bytes += meta.length;
    if (meta.protocol == firewall::Protocol::TCP) ++stats.tcp_packets;
    else if (meta.protocol == firewall::Protocol::UDP) ++stats.udp_packets;
    else if (meta.protocol == firewall::Protocol::ICMP) ++stats.icmp_packets;

    tracker.record(meta);
    bool blocked = cache.is_blocked(meta.src_ip, meta.dst_port);
    if (blocked) ++stats.blocked_packets;

    if (json_output) {
      std::cout << firewall::packet_to_json(meta, blocked) << '\n';
    } else {
      std::cout << firewall::protocol_to_string(meta.protocol) << " "
                << meta.src_ip << ":" << meta.src_port << " -> "
                << meta.dst_ip << ":" << meta.dst_port
                << (blocked ? " [BLOCKED]" : " [ALLOW]") << '\n';
    }
    return true;
  };

  if (mode == "pcap") {
    firewall::PcapReader reader;
    if (pcap_path.empty() || !reader.open(pcap_path)) {
      std::cerr << "Failed to open pcap file: " << pcap_path << '\n';
      return 1;
    }
    reader.read_all(handle_frame);
  } else if (mode == "live") {
    firewall::LiveCapture live;
    if (!live.open(iface)) {
      std::cerr << "Live capture unavailable (" << live.last_error() << ").\n";
      return 1;
    }
    g_active_capture = &live;
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    live.capture_loop(handle_frame, max_packets);
    g_active_capture = nullptr;
  } else {
    auto batch = firewall::generate_demo_batch();
    size_t count = 0;
    for (const auto& frame : batch) {
      handle_frame(frame.data(), frame.size(), now_ms());
      ++count;
      if (max_packets > 0 && count >= max_packets) break;
    }
  }

  std::cerr << "[firewall_capture] packets=" << stats.total_packets
            << " tcp=" << stats.tcp_packets
            << " udp=" << stats.udp_packets
            << " icmp=" << stats.icmp_packets
            << " blocked=" << stats.blocked_packets
            << " malformed=" << stats.malformed_packets << '\n';

  if (metrics_format == "json") {
    std::cerr << firewall::MetricsExporter::to_json(stats) << '\n';
  } else if (metrics_format == "prom") {
    std::cerr << firewall::MetricsExporter::to_prometheus(stats);
  }

  return 0;
}
