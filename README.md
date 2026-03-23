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
