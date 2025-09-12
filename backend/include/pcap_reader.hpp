#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace firewall {

/**
 * Dependency-free standard libpcap file reader supporting classic .pcap captures.
 */
class PcapReader {
public:
  using FrameCallback = std::function<bool(const uint8_t* data, size_t len, uint64_t ts_ms)>;

  bool open(const std::string& path);
  size_t read_all(const FrameCallback& callback);
  void close();
  bool is_swapped() const { return swapped_; }

private:
  std::string path_;
  bool swapped_ = false;
  bool opened_ = false;
  std::vector<uint8_t> buffer_;
};

} // namespace firewall
