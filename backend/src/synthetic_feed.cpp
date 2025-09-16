#include "synthetic_feed.hpp"

namespace firewall {

namespace {

void write_eth_ipv4_header(
    std::vector<uint8_t>& frame,
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint8_t protocol,
    uint16_t total_ip_len,
    uint8_t ttl) {
  frame.resize(14 + total_ip_len, 0);
  // Ethernet EtherType = 0x0800 (IPv4)
  frame[12] = 0x08;
  frame[13] = 0x00;

  uint8_t* ip = frame.data() + 14;
  ip[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
  ip[2] = static_cast<uint8_t>(total_ip_len >> 8);
  ip[3] = static_cast<uint8_t>(total_ip_len & 0xFF);
  ip[8] = ttl;
  ip[9] = protocol;
  for (size_t i = 0; i < 4; ++i) {
    ip[12 + i] = src_ip[i];
    ip[16 + i] = dst_ip[i];
  }
}

} // namespace

std::vector<uint8_t> build_ipv4_tcp_frame(
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint16_t src_port,
    uint16_t dst_port,
    uint8_t tcp_flags,
    uint8_t ttl) {
  std::vector<uint8_t> frame;
  write_eth_ipv4_header(frame, src_ip, dst_ip, 6, 20 + 20, ttl);
  uint8_t* tcp = frame.data() + 14 + 20;
  tcp[0] = static_cast<uint8_t>(src_port >> 8);
  tcp[1] = static_cast<uint8_t>(src_port & 0xFF);
  tcp[2] = static_cast<uint8_t>(dst_port >> 8);
  tcp[3] = static_cast<uint8_t>(dst_port & 0xFF);
  tcp[12] = 0x50; // Data offset = 5 (20 bytes)
  tcp[13] = tcp_flags;
  return frame;
}

std::vector<uint8_t> build_ipv4_udp_frame(
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint16_t src_port,
    uint16_t dst_port,
    uint8_t ttl) {
  std::vector<uint8_t> frame;
  write_eth_ipv4_header(frame, src_ip, dst_ip, 17, 20 + 8, ttl);
  uint8_t* udp = frame.data() + 14 + 20;
  udp[0] = static_cast<uint8_t>(src_port >> 8);
  udp[1] = static_cast<uint8_t>(src_port & 0xFF);
  udp[2] = static_cast<uint8_t>(dst_port >> 8);
  udp[3] = static_cast<uint8_t>(dst_port & 0xFF);
  udp[5] = 8;
  return frame;
}

std::vector<uint8_t> build_ipv4_icmp_frame(
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint8_t icmp_type,
    uint8_t icmp_code,
    uint8_t ttl) {
  std::vector<uint8_t> frame;
  write_eth_ipv4_header(frame, src_ip, dst_ip, 1, 20 + 8, ttl);
  uint8_t* icmp = frame.data() + 14 + 20;
  icmp[0] = icmp_type;
  icmp[1] = icmp_code;
  return frame;
}

std::vector<std::vector<uint8_t>> generate_demo_batch() {
  return {
      build_ipv4_tcp_frame({192, 168, 1, 25}, {10, 0, 0, 5}, 51512, 443, 0x02),
      build_ipv4_tcp_frame({185, 220, 101, 4}, {10, 0, 0, 5}, 41001, 22, 0x02),
      build_ipv4_tcp_frame({185, 220, 101, 4}, {10, 0, 0, 5}, 41002, 23, 0x02),
      build_ipv4_udp_frame({192, 168, 1, 10}, {1, 1, 1, 1}, 53000, 53),
      build_ipv4_icmp_frame({10, 10, 1, 2}, {10, 0, 0, 5}, 8, 0),
  };
}

} // namespace firewall
