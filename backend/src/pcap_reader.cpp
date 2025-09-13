#include "pcap_reader.hpp"
#include <cstring>
#include <fstream>

namespace firewall {

namespace {

uint32_t read_u32(const uint8_t* p, bool swapped) {
  if (!swapped) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
  }
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) |
         static_cast<uint32_t>(p[3]);
}

} // namespace

bool PcapReader::open(const std::string& path) {
  close();
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  if (!in.is_open()) return false;

  std::streamsize total = in.tellg();
  if (total < 24) return false;
  in.seekg(0, std::ios::beg);

  buffer_.resize(static_cast<size_t>(total));
  if (!in.read(reinterpret_cast<char*>(buffer_.data()), total)) {
    close();
    return false;
  }

  uint32_t magic = read_u32(buffer_.data(), false);
  if (magic == 0xa1b2c3d4U) {
    swapped_ = false;
  } else if (magic == 0xd4c3b2a1U) {
    swapped_ = true;
  } else {
    close();
    return false;
  }

  path_ = path;
  opened_ = true;
  return true;
}

size_t PcapReader::read_all(const FrameCallback& callback) {
  if (!opened_ || buffer_.size() < 24) return 0;

  size_t offset = 24;
  size_t count = 0;

  while (offset + 16 <= buffer_.size()) {
    const uint8_t* hdr = buffer_.data() + offset;
    uint32_t ts_sec = read_u32(hdr, swapped_);
    uint32_t ts_usec = read_u32(hdr + 4, swapped_);
    uint32_t incl_len = read_u32(hdr + 8, swapped_);
    offset += 16;

    if (incl_len > 65535 || offset + incl_len > buffer_.size()) {
      break;
    }

    uint64_t ts_ms = static_cast<uint64_t>(ts_sec) * 1000ULL + (ts_usec / 1000ULL);
    if (callback) {
      bool cont = callback(buffer_.data() + offset, incl_len, ts_ms);
      ++count;
      if (!cont) break;
    }
    offset += incl_len;
  }

  return count;
}

void PcapReader::close() {
  opened_ = false;
  swapped_ = false;
  path_.clear();
  buffer_.clear();
}

} // namespace firewall
