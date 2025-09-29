#include "flow_tracker.hpp"
#include "metrics_exporter.hpp"
#include "packet_parser.hpp"
#include "rule_cache.hpp"
#include "synthetic_feed.hpp"
#include <cassert>
#include <iostream>
#include <vector>

using namespace firewall;

int main() {
  // 1. Parse TCP SYN frame
  auto tcp_frame = build_ipv4_tcp_frame({192, 168, 1, 50}, {10, 0, 0, 1}, 54321, 443, 0x02);
  PacketMeta meta{};
  assert(parse_ethernet_ipv4_packet(tcp_frame.data(), tcp_frame.size(), 1000, meta));
  assert(meta.src_ip == "192.168.1.50");
  assert(meta.dst_ip == "10.0.0.1");
  assert(meta.protocol == Protocol::TCP);
  assert(meta.src_port == 54321);
  assert(meta.dst_port == 443);
  assert(meta.tcp_flags.syn == true);
  assert(meta.tcp_flags.ack == false);

  // 2. Parse UDP DNS frame
  auto udp_frame = build_ipv4_udp_frame({10, 0, 0, 8}, {1, 1, 1, 1}, 60123, 53);
  assert(parse_ethernet_ipv4_packet(udp_frame.data(), udp_frame.size(), 1100, meta));
  assert(meta.protocol == Protocol::UDP);
  assert(meta.dst_port == 53);

  // 3. Parse ICMP Echo Request frame
  auto icmp_frame = build_ipv4_icmp_frame({10, 0, 0, 9}, {10, 0, 0, 1}, 8, 0);
  assert(parse_ethernet_ipv4_packet(icmp_frame.data(), icmp_frame.size(), 1200, meta));
  assert(meta.protocol == Protocol::ICMP);
  assert(meta.icmp_type == 8);
  assert(meta.icmp_code == 0);

  // 4. Reject truncated buffer safely
  std::vector<uint8_t> short_buf(20, 0);
  assert(!parse_ethernet_ipv4_packet(short_buf.data(), short_buf.size(), 1300, meta));

  // 5. FlowTracker sliding window & port scan tracking
  FlowTracker tracker(5000);
  HostActivitySummary s1{};
  for (uint16_t p = 20; p < 25; ++p) {
    PacketMeta probe{};
    probe.src_ip = "203.0.113.9";
    probe.dst_port = p;
    probe.protocol = Protocol::TCP;
    probe.tcp_flags.syn = true;
    probe.length = 64;
    probe.timestamp_ms = 10000 + p;
    s1 = tracker.record(probe);
  }
  assert(s1.packets_in_window == 5);
  assert(s1.syn_packets_in_window == 5);
  assert(s1.unique_dst_ports == 5);

  // 6. RuleCache IP/port filtering and JSON serialization
  RuleCache cache;
  cache.block_ip("198.51.100.44");
  cache.block_port(23);
  assert(cache.is_blocked("198.51.100.44", 443) == true);
  assert(cache.is_blocked("10.0.0.5", 23) == true);
  cache.allow_ip("198.51.100.44");
  assert(cache.is_blocked("198.51.100.44", 23) == false);

  std::string json_line = packet_to_json(meta, true);
  assert(json_line.find("\"blocked\":true") != std::string::npos);

  // 7. 802.1Q VLAN unwrap & MetricsExporter checks
  std::vector<uint8_t> vlan_frame;
  vlan_frame.insert(vlan_frame.end(), tcp_frame.begin(), tcp_frame.begin() + 12);
  vlan_frame.push_back(0x81);
  vlan_frame.push_back(0x00);
  vlan_frame.push_back(0x00);
  vlan_frame.push_back(42); // VLAN ID 42
  vlan_frame.insert(vlan_frame.end(), tcp_frame.begin() + 12, tcp_frame.end());

  PacketMeta vlan_meta{};
  assert(parse_ethernet_ipv4_packet(vlan_frame.data(), vlan_frame.size(), 1400, vlan_meta));
  assert(vlan_meta.has_vlan == true);
  assert(vlan_meta.vlan_id == 42);
  assert(vlan_meta.dst_port == 443);

  EngineStats stats{};
  stats.total_packets = 5;
  stats.blocked_packets = 1;
  assert(MetricsExporter::to_json(stats).find("\"total_packets\":5") != std::string::npos);
  assert(MetricsExporter::to_prometheus(stats).find("firewall_packets_blocked_total 1") != std::string::npos);

  std::cout << "test_packet_parser passed.\n";
  return 0;
}
