#pragma once

#include <cstdint>
#include <functional>
#include <string>

namespace firewall {

/**
 * Raw Linux AF_PACKET socket capture with clean interface binding and privilege diagnostics.
 */
class LiveCapture {
public:
  using FrameCallback = std::function<bool(const uint8_t* data, size_t len, uint64_t ts_ms)>;

  LiveCapture() = default;
  ~LiveCapture();

  LiveCapture(const LiveCapture&) = delete;
  LiveCapture& operator=(const LiveCapture&) = delete;

  bool open(const std::string& interface_name = "");
  size_t capture_loop(const FrameCallback& callback, size_t max_packets = 0);
  void request_stop();
  void close();

  const std::string& last_error() const { return last_error_; }
  bool is_open() const { return sock_fd_ >= 0; }

private:
  int sock_fd_ = -1;
  volatile bool stop_requested_ = false;
  std::string last_error_;
};

} // namespace firewall
