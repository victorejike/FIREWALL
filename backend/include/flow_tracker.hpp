#pragma once

#include "packet_types.hpp"
#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace firewall {

struct HostActivitySummary {
  size_t packets_in_window = 0;
  size_t syn_packets_in_window = 0;
  size_t unique_dst_ports = 0;
  uint64_t total_bytes = 0;
};

/**
 * Tracks per-source-IP sliding window packet rates and touched destination ports.
 */
class FlowTracker {
public:
  explicit FlowTracker(uint64_t window_ms = 10000);

  HostActivitySummary record(const PacketMeta& pkt);
  void prune(uint64_t now_ms);
  size_t active_source_count() const;
  void clear();

private:
  struct SourceState {
    std::deque<uint64_t> timestamps;
    std::deque<uint64_t> syn_timestamps;
    std::unordered_map<uint16_t, uint64_t> port_last_seen;
    uint64_t total_bytes = 0;
  };

  uint64_t window_ms_;
  std::unordered_map<std::string, SourceState> sources_;
};

} // namespace firewall
