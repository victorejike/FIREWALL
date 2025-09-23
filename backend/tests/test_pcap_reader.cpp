#include "packet_parser.hpp"
#include "pcap_reader.hpp"
#include "synthetic_feed.hpp"
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <vector>

using namespace firewall;

namespace {

void write_u32_le(std::vector<uint8_t>& buf, uint32_t v) {
  buf.push_back(static_cast<uint8_t>(v & 0xFF));
  buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
  buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
  buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

void write_u16_le(std::vector<uint8_t>& buf, uint16_t v) {
  buf.push_back(static_cast<uint8_t>(v & 0xFF));
  buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

} // namespace

int main() {
  const char* tmp_path = "/tmp/fw_test_capture.pcap";
  std::vector<uint8_t> pcap;
  write_u32_le(pcap, 0xa1b2c3d4U); // magic
  write_u16_le(pcap, 2);           // major
  write_u16_le(pcap, 4);           // minor
  write_u32_le(pcap, 0);           // thiszone
  write_u32_le(pcap, 0);           // sigfigs
  write_u32_le(pcap, 65535);       // snaplen
  write_u32_le(pcap, 1);           // DLT_EN10MB (Ethernet)

  auto frame = build_ipv4_tcp_frame({192, 168, 10, 20}, {10, 0, 0, 2}, 44444, 80, 0x02);
  write_u32_le(pcap, 1700000000U);
  write_u32_le(pcap, 500000U);
  write_u32_le(pcap, static_cast<uint32_t>(frame.size()));
  write_u32_le(pcap, static_cast<uint32_t>(frame.size()));
  pcap.insert(pcap.end(), frame.begin(), frame.end());

  {
    std::ofstream out(tmp_path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(pcap.data()), static_cast<std::streamsize>(pcap.size()));
  }

  PcapReader reader;
  assert(reader.open(tmp_path));
  assert(!reader.is_swapped());

  size_t decoded = 0;
  size_t count = reader.read_all([&](const uint8_t* data, size_t len, uint64_t ts_ms) {
    PacketMeta meta{};
    assert(parse_ethernet_ipv4_packet(data, len, ts_ms, meta));
    assert(meta.src_ip == "192.168.10.20");
    assert(meta.dst_port == 80);
    ++decoded;
    return true;
  });

  std::remove(tmp_path);
  assert(count == 1 && decoded == 1);
  std::cout << "test_pcap_reader passed.\n";
  return 0;
}
