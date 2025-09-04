#include "packet_parser.hpp"
#include <sstream>

namespace firewall {

namespace {

uint16_t read_u16_be(const uint8_t* buf) {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[0]) << 8) | buf[1]);
}

} // namespace

std::string format_ipv4(const uint8_t* addr_bytes) {
  if (!addr_bytes) return "0.0.0.0";
  std::ostringstream oss;
  oss << static_cast<unsigned>(addr_bytes[0]) << '.'
      << static_cast<unsigned>(addr_bytes[1]) << '.'
      << static_cast<unsigned>(addr_bytes[2]) << '.'
      << static_cast<unsigned>(addr_bytes[3]);
  return oss.str();
}

std::string protocol_to_string(Protocol proto) {
  switch (proto) {
    case Protocol::TCP:
      return "tcp";
    case Protocol::UDP:
      return "udp";
    case Protocol::ICMP:
      return "icmp";
    default:
      return "unknown";
  }
}

bool parse_ethernet_ipv4_packet(
    const uint8_t* data,
    size_t length,
    uint64_t timestamp_ms,
    PacketMeta& out) {
  if (!data || length < 14 + 20) return false;

  size_t l2_offset = 14;
  uint16_t ethertype = read_u16_be(data + 12);
  if (ethertype != 0x0800) {
    return false;
  }

  const uint8_t* ip = data + l2_offset;
  size_t ip_avail = length - l2_offset;
  if (ip_avail < 20) return false;

  uint8_t version = static_cast<uint8_t>((ip[0] >> 4) & 0x0F);
  uint8_t ihl = static_cast<uint8_t>((ip[0] & 0x0F) * 4);
  if (version != 4 || ihl < 20 || ip_avail < ihl) return false;

  out = PacketMeta{};
  out.timestamp_ms = timestamp_ms;
  out.length = static_cast<uint16_t>(length > 65535 ? 65535 : length);
  out.ttl = ip[8];
  out.src_ip = format_ipv4(ip + 12);
  out.dst_ip = format_ipv4(ip + 16);

  uint8_t proto_num = ip[9];
  if (proto_num == 6) out.protocol = Protocol::TCP;
  else if (proto_num == 17) out.protocol = Protocol::UDP;
  else if (proto_num == 1) out.protocol = Protocol::ICMP;
  else out.protocol = Protocol::Unknown;

  return true;
}

} // namespace firewall
