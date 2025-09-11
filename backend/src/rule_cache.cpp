#include "rule_cache.hpp"
#include <fstream>

namespace firewall {

void RuleCache::block_ip(const std::string& ip) {
  if (!ip.empty()) {
    allowed_ips_.erase(ip);
    blocked_ips_.insert(ip);
  }
}

void RuleCache::allow_ip(const std::string& ip) {
  if (!ip.empty()) {
    blocked_ips_.erase(ip);
    allowed_ips_.insert(ip);
  }
}

void RuleCache::unblock_ip(const std::string& ip) {
  blocked_ips_.erase(ip);
}

void RuleCache::block_port(uint16_t port) {
  if (port > 0) blocked_ports_.insert(port);
}

void RuleCache::allow_port(uint16_t port) {
  blocked_ports_.erase(port);
}

bool RuleCache::is_blocked(const std::string& ip, uint16_t dst_port) const {
  if (allowed_ips_.count(ip) > 0) return false;
  if (blocked_ips_.count(ip) > 0) return true;
  if (dst_port > 0 && blocked_ports_.count(dst_port) > 0) return true;
  return false;
}

bool RuleCache::load_blocklist_file(const std::string& file_path) {
  std::ifstream in(file_path);
  if (!in.is_open()) return false;

  std::string line;
  while (std::getline(in, line)) {
    size_t start = line.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) continue;
    size_t end = line.find_last_not_of(" \t\r\n");
    std::string entry = line.substr(start, end - start + 1);
    if (entry.empty() || entry[0] == '#') continue;
    block_ip(entry);
  }
  return true;
}

size_t RuleCache::blocked_ip_count() const {
  return blocked_ips_.size();
}

void RuleCache::clear() {
  blocked_ips_.clear();
  allowed_ips_.clear();
  blocked_ports_.clear();
}

} // namespace firewall
