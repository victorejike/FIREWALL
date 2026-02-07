#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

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

echo "Install check complete."
