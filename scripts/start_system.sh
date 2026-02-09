#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HOST="${FIREWALL_HOST:-127.0.0.1}"
PORT="${FIREWALL_PORT:-8765}"
PROFILE="${FIREWALL_PROFILE:-default}"
DB_PATH="${FIREWALL_DB_PATH:-$ROOT_DIR/logs/firewall.db}"
API_KEY="${FIREWALL_API_KEY:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --db) DB_PATH="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--host 127.0.0.1] [--port 8765] [--profile home-lab] [--db path]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "$(dirname "$DB_PATH")"

if [ ! -x "$ROOT_DIR/backend/bin/firewall_capture" ]; then
  echo "Building C++ packet capture engine..."
  make -C "$ROOT_DIR/backend" all
fi

export PYTHONPATH="$ROOT_DIR${PYTHONPATH:+:$PYTHONPATH}"
ARGS=(--host "$HOST" --port "$PORT" --profile "$PROFILE" --db "$DB_PATH")
if [ -n "$API_KEY" ]; then
  ARGS+=(--api-key "$API_KEY")
fi

echo "Starting Ejicode Firewall on http://${HOST}:${PORT} (profile=${PROFILE})"
exec python3 -m middleware.api_server "${ARGS[@]}"
