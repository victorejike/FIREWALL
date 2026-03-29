# Ejicode Firewall

A real-time, zero-dependency firewall, intrusion detection system (IDS), application-layer guard SDK, and telemetry dashboard built with **C++17**, **Python 3**, **Node.js ESM**, and **Linux `nftables`/`iptables`**.

Designed so anyone can install and use it across three workflows:

| Use Case | How You Run It | Key Guide |
| --- | --- | --- |
| **In Your Own Project** | Embed `sdk/python` (Flask, FastAPI, Django) or `sdk/node` (Express, `node:http`) directly inside your web app | [Project Integration Guide](docs/PROJECT_INTEGRATION.md) |
| **On Your Home Network** | Protect a Raspberry Pi, Linux desktop, or LAN gateway with the `home-network` profile and web console | [Home Network Guide](docs/HOME_NETWORK.md) |
| **In Your Home Lab** | Segment VLANs, Docker bridges, Proxmox nodes, and WireGuard VPNs + replay safe attack drills (`lab_sim.py`) | [Home Lab Guide](docs/HOME_LAB.md) |

## Architecture Overview

```text
  NIC / PCAP / Demo Frames       Your App (Flask / FastAPI / Express)
            |                                     |
            v                                     v
  [ C++17 firewall_capture ]            [ Python / Node App SDK ]
   Ethernet / 802.1Q / L3 / L4           CIDR, Rate Limit, Probe Block
            |                                     |
            +---------> [ Python Middleware ] <---+
                        Rule Engine + IDS + SQLite WAL
                                  |
            +---------------------+---------------------+
            v                                           v
  [ Web Dashboard & HTTP/SSE API ]          [ Linux Kernel Enforcer ]
   Live Feed, Rules, Bans, /metrics          nftables / iptables (dry-run default)
```

## 60-Second Quickstart & Installation

Requires only **`g++`**, **`make`**, and **`python3`** (optional `node` / `nftables` / `docker`):

```bash
git clone https://github.com/victorejike/FIREWALL.git
cd FIREWALL

# 1. Build C++ engine, run unit checks, and validate shipped profiles
bash scripts/install.sh

# 2. Launch the web dashboard with safe simulated home-lab traffic
bash scripts/start_system.sh --profile home-lab --port 8765 --demo-feed
```

Open **`http://127.0.0.1:8765`** to explore the live telemetry stream, rules builder, IP bans, and generated `nftables`/`iptables` policy scripts.

### Alternative Install Targets

- **Python CLI + Project SDK (`fwctl` & `sdk.python`):**
  ```bash
  pip install --no-build-isolation --no-deps -e /path/to/FIREWALL
  ```
- **Node.js Project SDK (`@ejicode/firewall-guard`):**
  ```bash
  npm install /path/to/FIREWALL/sdk/node
  ```
- **Docker Compose Sandbox:**
  ```bash
  docker compose -f docker-compose.lab.yml --profile demo up --build
  ```

See [Installation Guide](docs/INSTALLATION.md) for Debian/Ubuntu/Raspberry Pi OS `apt` dependencies and `systemd` setup.

## Use It in Your Own Project

Protect any Python or Node.js web backend in minutes without third-party dependencies. Both SDKs block malicious scanners (`sqlmap`, `nikto`), path traversal (`../../etc/passwd`, `/.env`), and abusive IP floods — and can forward events straight into your central firewall dashboard.

### Python (Flask, Django, FastAPI, Gunicorn)

```python
from flask import Flask
from sdk.python import FirewallGuard, GuardConfig

app = Flask(__name__)
guard = FirewallGuard(GuardConfig(
    allow_cidrs=("10.0.0.0/8", "192.168.1.0/24"),
    block_cidrs=("203.0.113.0/24",),
    max_requests_per_window=100,
    window_sec=60,
    auto_ban_sec=300,
    report_url="http://127.0.0.1:8765/api/events/ingest",  # optional dashboard feed
))
app.wsgi_app = guard.wsgi_middleware(app.wsgi_app)
# FastAPI / ASGI 3: protected_app = guard.asgi_middleware(app)
```

### Node.js (Express / Fastify / `node:http`)

```js
import express from "express";
import { FirewallGuard } from "@ejicode/firewall-guard";

const app = express();
const guard = new FirewallGuard({
  allowCidrs: ["192.168.1.0/24"],
  blockCidrs: ["203.0.113.0/24"],
  maxRequests: 120,
  windowSec: 60,
  autoBanSec: 300,
  reportUrl: "http://127.0.0.1:8765/api/events/ingest",
});

app.use(guard.expressMiddleware());
```

Full examples including Nginx/Caddy `trusted_proxies` and Prometheus scraping: [Project Integration Guide](docs/PROJECT_INTEGRATION.md).

## Use It on Your Home Network

Protect your home Wi-Fi/wired LAN devices, NAS, or Raspberry Pi server using the `home-network` profile:

1. **Start the firewall dashboard with LAN-safe defaults:**
   ```bash
   bash scripts/start_system.sh --profile home-network --port 8765
   ```
2. **Feed live network packets from your NIC (e.g., `eth0` or `wlan0`) into the monitor:**
   ```bash
   sudo ./backend/bin/firewall_capture --mode live --iface eth0 --json \
     | python3 -m middleware.data_processor --target http://127.0.0.1:8765
   ```
3. **Preview and safely enforce host rules (`nftables` / `iptables`):**
   ```bash
   python3 cli/fwctl.py --profile home-network allow 192.168.1.0/24
   python3 cli/fwctl.py --profile home-network apply         # dry-run preview
   sudo python3 cli/fwctl.py --profile home-network apply --apply
   ```

The `home-network` profile permits local RFC1918 devices (`192.168.0.0/16`, `10.0.0.0/8`), mDNS (`5353/udp`), and DNS (`53/udp`) while blocking external Telnet (`23`), SMB (`445`), and RDP (`3389`) probes. See [Home Network Guide](docs/HOME_NETWORK.md).

## Use It in Your Home Lab

Designed for Proxmox VE nodes, Docker bridges, WireGuard VPN hosts (`51820/udp`), and isolated VLAN sandboxes:

1. **Generate a custom schema-validated lab policy for your subnets & ports:**
   ```bash
   python3 scripts/setup_home_lab_vlan.py \
     --mgmt-cidr 10.10.0.0/24 \
     --docker-cidr 172.18.0.0/16 \
     --wireguard-port 51820 \
     --ports 8006 9443 \
     --output config/profiles/my-lab.json
   ```
2. **Test IDS alerts & auto-banning safely with the traffic simulator:**
   ```bash
   # Launch dashboard and replay port scans, SSH brute-force, SYN floods, and benign LAN traffic
   bash scripts/start_system.sh --profile home-lab --port 8765 --demo-feed
   # Or run scenarios individually:
   python3 scripts/lab_sim.py --scenario port_scan --target http://127.0.0.1:8765
   ```
3. **Inspect offline `.pcap` traces from lab VMs:**
   ```bash
   ./backend/bin/firewall_capture --mode pcap --pcap lab-capture.pcap --json \
     | python3 -m middleware.data_processor --target http://127.0.0.1:8765
   ```

See [Home Lab Guide](docs/HOME_LAB.md) and [`docker-compose.lab.yml`](docker-compose.lab.yml).

## Built-in Firewall Profiles

| Profile | Description |
| --- | --- |
| `default` | Inbound block, outbound allow, HTTPS allow, SSH rate-limit, Telnet/SMB block |
| `home-network` | Permits LAN RFC1918 + mDNS/DNS, drops WAN Telnet/SMB/RDP probes |
| `home-lab` | Permits WireGuard `51820/udp`, lab VLANs, web ports (`80`/`443`), tight IDS auto-ban |
| `app-server` | Public web server defaults + private CIDR rules for Postgres/Redis |
| `strict-lockdown` | Emergency bastion lockdown dropping unsolicited inbound ports |

## CLI (`fwctl`) & HTTP/SSE API

```bash
fwctl status                              # Active profile, kernel backend & counters
fwctl profiles                            # List shipped profiles
fwctl allow 192.168.1.0/24                # Permit subnet
fwctl block 203.0.113.50 --ttl 1800       # Dynamic TTL ban
fwctl rules list                          # Inspect active rules
fwctl --profile home-lab apply            # Safe dry-run nftables/iptables preview
fwctl simulate                            # Inject sample LAN & scan burst
fwctl serve --host 127.0.0.1 --port 8765  # Start web dashboard + SSE + /metrics
```

See [Usage Guide](docs/USAGE.md) for the full REST API (`GET /api/stats`, `GET /api/stream`, `GET /metrics`, `POST /api/rules`, `POST /api/bans`) and `X-API-Key` authentication details.

## Safety Defaults & Verification

- **Non-Destructive by Default:** `fwctl apply` and `/api/enforcer/apply` default to `dry_run=true`, printing generated `nftables`/`iptables` policies without mutating host networking unless `--apply` is explicitly supplied as root.
- **Full Test Suite:** Run all C++17 packet parser/PCAP tests, Python middleware/CLI/SDK/E2E tests, Node.js SDK/UI tests, and operational manifest checks:
  ```bash
  make test
  ```

## Repository Structure

```text
├── backend/       # C++17 raw socket capture, .pcap reader, L2/L3/L4 parser, flow tracker
├── middleware/    # Python rule engine, IDS detector, SQLite WAL store, nftables/iptables enforcer, API
├── sdk/           # Zero-dependency Python (WSGI/ASGI) & Node.js (Express/HTTP) firewall SDKs
├── cli/           # fwctl terminal management utility
├── frontend/      # Vanilla dark-mode telemetry dashboard & live SSE stream UI
├── config/        # JSON Schema + 5 built-in profiles (home-network, home-lab, app-server, etc.)
├── scripts/       # install.sh, start_system.sh, lab_sim.py, setup_home_lab_vlan.py, systemd units
└── docs/          # Architecture, Installation, Usage, Home Network, Home Lab, Project Integration
```

## Documentation Index

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Installation Guide](docs/INSTALLATION.md)
- [Usage & API Reference](docs/USAGE.md)
- [Home Network Guide](docs/HOME_NETWORK.md)
- [Home Lab Guide](docs/HOME_LAB.md)
- [Integrating into Your Own Project](docs/PROJECT_INTEGRATION.md)
- [Security Policy](SECURITY.md) &middot; [Contributing](CONTRIBUTING.md)
