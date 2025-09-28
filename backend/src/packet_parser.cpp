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
  bool has_vlan = false;
  uint16_t vlan_id = 0;

  if (ethertype == 0x8100) {
    if (length < 18 + 20) return false;
    has_vlan = true;
    vlan_id = static_cast<uint16_t>(read_u16_be(data + 14) & 0x0FFFU);
    ethertype = read_u16_be(data + 16);
    l2_offset = 18;
  }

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
  out.has_vlan = has_vlan;
  out.vlan_id = vlan_id;
  out.timestamp_ms = timestamp_ms;
  out.length = static_cast<uint16_t>(length > 65535 ? 65535 : length);
  out.ttl = ip[8];
  out.src_ip = format_ipv4(ip + 12);
  out.dst_ip = format_ipv4(ip + 16);

  uint8_t proto_num = ip[9];
  const uint8_t* l4 = ip + ihl;
  size_t l4_avail = ip_avail - ihl;

  if (proto_num == 6) {
    out.protocol = Protocol::TCP;
    if (l4_avail < 20) return false;
    out.src_port = read_u16_be(l4);
    out.dst_port = read_u16_be(l4 + 2);
    uint8_t data_offset = static_cast<uint8_t>(((l4[12] >> 4) & 0x0F) * 4);
    if (data_offset < 20 || l4_avail < data_offset) return false;
    uint8_t flags = l4[13];
    out.tcp_flags.fin = (flags & 0x01) != 0;
    out.tcp_flags.syn = (flags & 0x02) != 0;
    out.tcp_flags.rst = (flags & 0x04) != 0;
    out.tcp_flags.psh = (flags & 0x08) != 0;
    out.tcp_flags.ack = (flags & 0x10) != 0;
    out.tcp_flags.urg = (flags & 0x20) != 0;
  } else if (proto_num == 17) {
    out.protocol = Protocol::UDP;
    if (l4_avail < 8) return false;
    out.src_port = read_u16_be(l4);
    out.dst_port = read_u16_be(l4 + 2);
  } else if (proto_num == 1) {
    out.protocol = Protocol::ICMP;
    if (l4_avail < 4) return false;
    out.icmp_type = l4[0];
    out.icmp_code = l4[1];
  } else {
    out.protocol = Protocol::Unknown;
  }

  return true;
}

std::string packet_to_json(const PacketMeta& meta, bool blocked) {
  std::ostringstream oss;
  oss << "{"
      << "\"timestamp_ms\":" << meta.timestamp_ms << ","
      << "\"src_ip\":\"" << meta.src_ip << "\","
      << "\"dst_ip\":\"" << meta.dst_ip << "\","
      << "\"src_port\":" << meta.src_port << ","
      << "\"dst_port\":" << meta.dst_port << ","
      << "\"protocol\":\"" << protocol_to_string(meta.protocol) << "\","
      << "\"length\":" << meta.length << ","
      << "\"ttl\":" << static_cast<unsigned>(meta.ttl) << ","
      << "\"vlan_id\":" << meta.vlan_id << ","
      << "\"syn\":" << (meta.tcp_flags.syn ? "true" : "false") << ","
      << "\"ack\":" << (meta.tcp_flags.ack ? "true" : "false") << ","
      << "\"blocked\":" << (blocked ? "true" : "false")
      << "}";
  return oss.str();
}

} // namespace firewall
