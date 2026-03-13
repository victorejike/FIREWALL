# Usage Guide

This guide covers launching the firewall console, managing rules via `fwctl`, streaming real-time telemetry, and safely enforcing rules on Linux hosts.

## 1. Launch the Web Console & Live API

```bash
# Quick start with built-in sample attack & LAN traffic preloaded
bash scripts/start_system.sh --profile home-lab --port 8765 --demo-feed
```

Open `http://127.0.0.1:8765` in your browser to inspect:
- Real-time Allowed vs Blocked packet stream (via Server-Sent Events `/api/stream`)
- Protocol distribution (`TCP` / `UDP` / `ICMP`) and top blocked source IPs
- Profile switcher (`default`, `home-network`, `home-lab`, `app-server`, `strict-lockdown`)
- Rule builder, IP ban manager, IDS alerts acknowledgement, and `nftables`/`iptables` policy preview

## 2. Operate with the `fwctl` CLI

```bash
# Inspect status & available profiles
python3 cli/fwctl.py status
python3 cli/fwctl.py profiles

# Allow a trusted LAN subnet or ban an attacker IP for 30 minutes
python3 cli/fwctl.py allow 192.168.1.0/24
python3 cli/fwctl.py block 203.0.113.55 --ttl 1800 --reason "Scanner probe"
python3 cli/fwctl.py unban 203.0.113.55

# View recent blocked packets and unacknowledged IDS alerts
python3 cli/fwctl.py events --action block --limit 20
python3 cli/fwctl.py alerts --unack
```

## 3. HTTP REST & SSE API Reference

| Method & Path | Description | Auth Required |
| --- | --- | --- |
| `GET /api/health` | Engine health, active profile, detected Linux backend | No |
| `GET /api/stats` | Traffic totals, active bans, unacked alerts, top blocked IPs | No |
| `GET /api/events?action=block&limit=50` | Filter historical packet logs | No |
| `GET /api/stream` | Server-Sent Events live packet & alert feed | No |
| `GET /metrics` | Prometheus text exposition telemetry | No |
| `POST /api/rules` | Create a new allow / block / rate_limit rule | Yes (if `--api-key` set) |
| `POST /api/bans` | Ban an IP address with `ttl_sec` | Yes (if `--api-key` set) |
| `POST /api/profiles/switch` | Hot-switch profile while preserving active bans | Yes (if `--api-key` set) |

```bash
curl -s http://127.0.0.1:8765/api/stats
curl -X POST http://127.0.0.1:8765/api/bans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-secret" \
  -d '{"ip":"203.0.113.90","ttl_sec":600}'
```

## 4. Safe Kernel Enforcement (`nftables` / `iptables`) & Backups

Always inspect generated host firewall rules first (dry-run is the default):

```bash
# Preview generated nftables/iptables script safely
python3 cli/fwctl.py --profile home-network apply

# Commit rules to kernel only when satisfied (requires root)
sudo python3 cli/fwctl.py --profile home-network apply --apply
```

Before changing production rules, snapshot and restore safely:

```bash
bash scripts/backup_rules.sh
bash scripts/restore_rules.sh backups/firewall-backup-*.tar.gz
```
