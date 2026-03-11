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
