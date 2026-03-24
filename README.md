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
