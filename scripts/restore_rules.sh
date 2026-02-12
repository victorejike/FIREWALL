#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path/to/firewall-backup.tar.gz>" >&2
  exit 1
fi

ARCHIVE="$1"
if [ ! -f "$ARCHIVE" ]; then
  echo "Backup archive not found: $ARCHIVE" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

tar -xzf "$ARCHIVE" -C "$TMP_DIR"
if [ ! -d "$TMP_DIR/config" ]; then
  echo "Invalid backup: missing config/ directory" >&2
  exit 1
fi

PYTHONPATH="$ROOT_DIR" python3 - "$TMP_DIR/config" <<'PY'
import sys
from pathlib import Path
from middleware.config_loader import list_profiles, load_profile
cfg_dir = Path(sys.argv[1])
profiles = list_profiles(cfg_dir)
if not profiles:
    raise SystemExit("No valid profiles found inside backup archive")
for name in profiles:
    load_profile(name, cfg_dir)
print(f"Verified backup profiles: {', '.join(profiles)}")
PY

tar -xzf "$ARCHIVE" -C "$ROOT_DIR"
echo "Restored backup cleanly from $ARCHIVE"
