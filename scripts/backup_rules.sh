#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/backups}"
mkdir -p "$OUT_DIR"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="$OUT_DIR/firewall-backup-${STAMP}.tar.gz"

ITEMS=("config")
if [ -f "$ROOT_DIR/logs/firewall.db" ]; then
  ITEMS+=("logs/firewall.db")
fi

tar -czf "$ARCHIVE" -C "$ROOT_DIR" "${ITEMS[@]}"
echo "Created backup: $ARCHIVE"
