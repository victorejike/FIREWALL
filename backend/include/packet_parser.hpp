#pragma once

#include "packet_types.hpp"
#include <cstddef>
#include <cstdint>
#include <string>

namespace firewall {

/**
 * Parses a raw Ethernet + IPv4 frame (with optional 802.1Q VLAN tag) into PacketMeta.
 * Returns false if truncated, non-IPv4, or invalid header length.
 */
bool parse_ethernet_ipv4_packet(
    const uint8_t* data,
    size_t length,
    uint64_t timestamp_ms,
    PacketMeta& out);

/**
 * Formats an IPv4 32-bit network-order or byte array into dotted-quad notation.
 */
std::string format_ipv4(const uint8_t* addr_bytes);

/**
 * Converts a Protocol enum to lowercase protocol identifier string.
 */
std::string protocol_to_string(Protocol proto);

/**
 * Serializes a parsed PacketMeta record to compact single-line NDJSON.
 */
std::string packet_to_json(const PacketMeta& meta, bool blocked = false);

} // namespace firewall
