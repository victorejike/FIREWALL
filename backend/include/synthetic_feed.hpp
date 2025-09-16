#pragma once

#include <array>
#include <cstdint>
#include <vector>

namespace firewall {

/**
 * Constructs synthetic Ethernet+IPv4 frames for unprivileged demo capture and lab tests.
 */
std::vector<uint8_t> build_ipv4_tcp_frame(
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint16_t src_port,
    uint16_t dst_port,
    uint8_t tcp_flags,
    uint8_t ttl = 64);

std::vector<uint8_t> build_ipv4_udp_frame(
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint16_t src_port,
    uint16_t dst_port,
    uint8_t ttl = 64);

std::vector<uint8_t> build_ipv4_icmp_frame(
    const std::array<uint8_t, 4>& src_ip,
    const std::array<uint8_t, 4>& dst_ip,
    uint8_t icmp_type,
    uint8_t icmp_code,
    uint8_t ttl = 64);

std::vector<std::vector<uint8_t>> generate_demo_batch();

} // namespace firewall
