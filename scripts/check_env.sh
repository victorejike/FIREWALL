#!/usr/bin/env bash
set -euo pipefail

echo "=== Ejicode Firewall Environment Check ==="
for tool in g++ make python3; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf "[OK]   %-12s -> %s\n" "$tool" "$(command -v "$tool")"
  else
    printf "[MISS] %-12s (required)\n" "$tool"
    exit 1
  fi
done

for opt in node nft iptables ufw docker; do
  if command -v "$opt" >/dev/null 2>&1; then
    printf "[OK]   %-12s -> %s\n" "$opt" "$(command -v "$opt")"
  else
    printf "[INFO] %-12s not installed (optional)\n" "$opt"
  fi
done
