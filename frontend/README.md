# Firewall Web Console (`frontend/`)

Zero-build vanilla ES-module web dashboard served directly by `middleware/api_server.py`.

## Features

- **Real-time SSE Stream (`/api/stream`)**: Watches allowed/blocked packet telemetry and IDS alerts without full page reloads.
- **Traffic Mix & Top Offenders**: Shows allowed vs blocked ratios, protocol breakdown (`TCP`, `UDP`, `ICMP`), and top offending source IPs.
- **Profile Switching**: Switch cleanly between `default`, `home-network`, `home-lab`, `app-server`, and `strict-lockdown`.
- **Interactive Rule & Ban Management**: Create, toggle, or delete firewall rules, issue TTL IP bans, and acknowledge IDS alerts.
- **Kernel Policy Preview**: Inspect generated Linux `nftables` and `iptables` scripts before committing anything to host kernel tables.
- **Optional API Key Support**: Click **API Key** in the topbar to store `X-API-Key` locally when the server enforces authentication.

## Launch

```bash
python3 cli/fwctl.py serve --host 127.0.0.1 --port 8765
# Open http://127.0.0.1:8765
```

## Verify Frontend

```bash
node frontend/tests/verify_frontend.mjs
```
