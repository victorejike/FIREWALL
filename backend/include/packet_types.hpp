#pragma once

#include <cstdint>
#include <string>

namespace firewall {

enum class Protocol : uint8_t {
  Unknown = 0,
  ICMP = 1,
  TCP = 6,
  UDP = 17,
};

enum class Direction : uint8_t {
  Inbound = 0,
  Outbound = 1,
};

struct TcpFlags {
  bool fin = false;
  bool syn = false;
  bool rst = false;
  bool psh = false;
  bool ack = false;
  bool urg = false;
};

struct PacketMeta {
  uint64_t timestamp_ms = 0;
  std::string src_ip;
  std::string dst_ip;
  uint16_t src_port = 0;
  uint16_t dst_port = 0;
  Protocol protocol = Protocol::Unknown;
  uint16_t length = 0;
  uint8_t ttl = 0;
  uint16_t vlan_id = 0;
  bool has_vlan = false;
  TcpFlags tcp_flags{};
  uint8_t icmp_type = 0;
  uint8_t icmp_code = 0;
  Direction direction = Direction::Inbound;
};

struct EngineStats {
  uint64_t total_packets = 0;
  uint64_t total_bytes = 0;
  uint64_t tcp_packets = 0;
  uint64_t udp_packets = 0;
  uint64_t icmp_packets = 0;
  uint64_t blocked_packets = 0;
  uint64_t malformed_packets = 0;
};

} // namespace firewall
