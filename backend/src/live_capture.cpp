#include "live_capture.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace firewall {

LiveCapture::~LiveCapture() {
  close();
}

bool LiveCapture::open(const std::string& interface_name) {
  close();
  stop_requested_ = false;
  last_error_.clear();

  int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd < 0) {
    last_error_ = std::string("socket(AF_PACKET) failed: ") + std::strerror(errno);
    return false;
  }

  if (!interface_name.empty()) {
    if (interface_name.size() >= IFNAMSIZ) {
      last_error_ = "Interface name exceeds IFNAMSIZ limit: " + interface_name;
      ::close(fd);
      return false;
    }
    unsigned int if_idx = ::if_nametoindex(interface_name.c_str());
    if (if_idx == 0) {
      last_error_ = "Unknown network interface: " + interface_name;
      ::close(fd);
      return false;
    }

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(if_idx);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0) {
      last_error_ = std::string("bind() failed on ") + interface_name + ": " + std::strerror(errno);
      ::close(fd);
      return false;
    }
  }

  sock_fd_ = fd;
  return true;
}

size_t LiveCapture::capture_loop(const FrameCallback& callback, size_t max_packets) {
  if (sock_fd_ < 0) return 0;

  std::vector<uint8_t> buf(65536);
  size_t captured = 0;

  while (!stop_requested_) {
    pollfd pfd{};
    pfd.fd = sock_fd_;
    pfd.events = POLLIN;
    int ready = ::poll(&pfd, 1, 250);
    if (ready < 0) {
      if (errno == EINTR) continue;
      last_error_ = std::string("poll() error: ") + std::strerror(errno);
      break;
    }
    if (ready == 0) continue;

    ssize_t n = ::recvfrom(sock_fd_, buf.data(), buf.size(), 0, nullptr, nullptr);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      break;
    }

    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    if (callback) {
      bool cont = callback(buf.data(), static_cast<size_t>(n), static_cast<uint64_t>(now));
      ++captured;
      if (!cont) break;
    }
    if (max_packets > 0 && captured >= max_packets) break;
  }

  return captured;
}

void LiveCapture::request_stop() {
  stop_requested_ = true;
}

void LiveCapture::close() {
  if (sock_fd_ >= 0) {
    ::close(sock_fd_);
    sock_fd_ = -1;
  }
}

} // namespace firewall
