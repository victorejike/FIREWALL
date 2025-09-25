#include "metrics_exporter.hpp"
#include <sstream>

namespace firewall {

std::string MetricsExporter::to_json(const EngineStats& stats) {
  std::ostringstream oss;
  oss << "{"
      << "\"total_packets\":" << stats.total_packets << ","
      << "\"total_bytes\":" << stats.total_bytes << ","
      << "\"tcp_packets\":" << stats.tcp_packets << ","
      << "\"udp_packets\":" << stats.udp_packets << ","
      << "\"icmp_packets\":" << stats.icmp_packets << ","
      << "\"blocked_packets\":" << stats.blocked_packets << ","
      << "\"malformed_packets\":" << stats.malformed_packets
      << "}";
  return oss.str();
}

std::string MetricsExporter::to_prometheus(const EngineStats& stats) {
  std::ostringstream oss;
  oss << "firewall_packets_total " << stats.total_packets << '\n'
      << "firewall_bytes_total " << stats.total_bytes << '\n'
      << "firewall_packets_blocked_total " << stats.blocked_packets << '\n'
      << "firewall_packets_malformed_total " << stats.malformed_packets << '\n';
  return oss.str();
}

} // namespace firewall
