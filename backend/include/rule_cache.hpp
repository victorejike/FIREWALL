#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>

namespace firewall {

/**
 * Fast-path in-memory IP blocklist & allowlist cache with port filter support.
 */
class RuleCache {
public:
  void block_ip(const std::string& ip);
  void allow_ip(const std::string& ip);
  void unblock_ip(const std::string& ip);
  void block_port(uint16_t port);
  void allow_port(uint16_t port);

  bool is_blocked(const std::string& ip, uint16_t dst_port) const;
  bool load_blocklist_file(const std::string& file_path);

  size_t blocked_ip_count() const;
  void clear();

private:
  std::unordered_set<std::string> blocked_ips_;
  std::unordered_set<std::string> allowed_ips_;
  std::unordered_set<uint16_t> blocked_ports_;
};

} // namespace firewall
