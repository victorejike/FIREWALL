#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

INSTALL_CLI=0
GRANT_CAPS=0
for arg in "$@"; do
  case "$arg" in
    --install-cli) INSTALL_CLI=1 ;;
    --with-caps) GRANT_CAPS=1 ;;
    -h|--help)
      echo "Usage: $0 [--install-cli] [--with-caps]"
      exit 0
      ;;
  esac
done

echo "==> Checking host prerequisites"
bash "$ROOT_DIR/scripts/check_env.sh"

echo "==> Building C++17 packet capture & inspection engine"
make -C "$ROOT_DIR/backend" all test

echo "==> Ensuring runtime directories"
mkdir -p "$ROOT_DIR/logs" "$ROOT_DIR/backups"

echo "==> Validating firewall profiles and running Python self-check"
PYTHONPATH="$ROOT_DIR" python3 - <<'PY'
from middleware.config_loader import list_profiles, load_profile
profiles = list_profiles()
for name in profiles:
    load_profile(name)
print(f"Validated {len(profiles)} firewall profiles: {', '.join(profiles)}")
PY

if [ "$INSTALL_CLI" -eq 1 ]; then
  echo "==> Installing fwctl and Python SDK in editable mode"
  python3 -m pip install --no-build-isolation --no-deps -e "$ROOT_DIR"
fi

if [ "$GRANT_CAPS" -eq 1 ]; then
  if command -v setcap >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    setcap cap_net_raw,cap_net_admin=eip "$ROOT_DIR/backend/bin/firewall_capture"
    echo "Granted CAP_NET_RAW/CAP_NET_ADMIN to backend/bin/firewall_capture"
  else
    echo "To run live interface capture without full root later, run:"
    echo "  sudo setcap cap_net_raw,cap_net_admin=eip $ROOT_DIR/backend/bin/firewall_capture"
  fi
fi

echo "Install check complete."
