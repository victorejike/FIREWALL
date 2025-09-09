#include "flow_tracker.hpp"

namespace firewall {

FlowTracker::FlowTracker(uint64_t window_ms)
    : window_ms_(window_ms > 0 ? window_ms : 10000) {}

HostActivitySummary FlowTracker::record(const PacketMeta& pkt) {
  auto& state = sources_[pkt.src_ip];
  uint64_t now = pkt.timestamp_ms;
  uint64_t cutoff = now > window_ms_ ? now - window_ms_ : 0;

  while (!state.timestamps.empty() && state.timestamps.front() < cutoff) {
    state.timestamps.pop_front();
  }
  while (!state.syn_timestamps.empty() && state.syn_timestamps.front() < cutoff) {
    state.syn_timestamps.pop_front();
  }
  for (auto it = state.port_last_seen.begin(); it != state.port_last_seen.end();) {
    if (it->second < cutoff) {
      it = state.port_last_seen.erase(it);
    } else {
      ++it;
    }
  }

  state.timestamps.push_back(now);
  if (pkt.protocol == Protocol::TCP && pkt.tcp_flags.syn && !pkt.tcp_flags.ack) {
    state.syn_timestamps.push_back(now);
  }
  if (pkt.dst_port > 0) {
    state.port_last_seen[pkt.dst_port] = now;
  }
  state.total_bytes += pkt.length;

  HostActivitySummary summary;
  summary.packets_in_window = state.timestamps.size();
  summary.syn_packets_in_window = state.syn_timestamps.size();
  summary.unique_dst_ports = state.port_last_seen.size();
  summary.total_bytes = state.total_bytes;
  return summary;
}

void FlowTracker::prune(uint64_t now_ms) {
  uint64_t cutoff = now_ms > window_ms_ ? now_ms - window_ms_ : 0;
  for (auto it = sources_.begin(); it != sources_.end();) {
    auto& state = it->second;
    while (!state.timestamps.empty() && state.timestamps.front() < cutoff) {
      state.timestamps.pop_front();
    }
    if (state.timestamps.empty()) {
      it = sources_.erase(it);
    } else {
      ++it;
    }
  }
}

size_t FlowTracker::active_source_count() const {
  return sources_.size();
}

void FlowTracker::clear() {
  sources_.clear();
}

} // namespace firewall
