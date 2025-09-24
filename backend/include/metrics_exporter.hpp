#pragma once

#include "packet_types.hpp"
#include <string>

namespace firewall {

/**
 * Formats cumulative firewall packet and byte counters into Prometheus-compatible or JSON lines.
 */
class MetricsExporter {
public:
  static std::string to_json(const EngineStats& stats);
  static std::string to_prometheus(const EngineStats& stats);
};

} // namespace firewall
