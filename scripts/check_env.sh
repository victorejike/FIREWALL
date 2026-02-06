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

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "Compiler: $(g++ --version | head -n1)"
echo "Python  : $(python3 --version)"
PYTHONPATH="$ROOT_DIR" python3 - <<'PY'
from middleware.system_enforcer import detect_firewall_backend
info = detect_firewall_backend()
print(f"Firewall kernel preference: {info['preferred']} (is_root={info['is_root']})")
PY
