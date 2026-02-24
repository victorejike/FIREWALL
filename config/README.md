# Firewall Configuration Profiles (`config/`)

All JSON rulesets are validated against `config/firewall_rules.schema.json` by `middleware/config_loader.py` before taking effect.

## Built-In Profiles

| Profile | Intended Use | Key Rules |
| --- | --- | --- |
| `default` (`firewall_rules.json`) | Balanced general host policy | Default inbound block, outbound allow, HTTPS `443/tcp`, rate-limited SSH `22/tcp`, drops Telnet `23` & SMB `445` |
| `home-network` | Home routers, Raspberry Pi gateways, desktop LANs | Permits RFC1918 LAN (`192.168.0.0/16`, `10.0.0.0/8`), mDNS `5353/udp`, DNS `53`, blocks WAN Telnet/SMB/RDP |
| `home-lab` | Proxmox, Docker hosts, VM clusters, WireGuard labs | Permits WireGuard `51820/udp`, management VLANs, HTTP/HTTPS (`80`/`443`), tight SSH/port-scan IDS auto-ban |
| `app-server` | Web APIs & microservice hosts | Allows HTTP/HTTPS (`80`, `443`), PostgreSQL/Redis restricted to private VPC CIDR, aggressive SYN/port-scan limits |
| `strict-lockdown` | Emergency bastion / high-risk lockdown | Drops nearly all inbound traffic except explicit loopback & allowlisted admin IPs, low IDS thresholds |

## Tuning IDS Thresholds

Each profile includes a `"thresholds"` block:
- `port_scan_ports`: Distinct destination ports within window triggering `port_scan` alert
- `syn_flood_per_sec`: SYN-without-ACK packet rate per source IP triggering `syn_flood`
- `ssh_brute_per_min`: Inbound attempts on port 22/3389/5900 triggering brute-force auto-ban
- `auto_ban_ttl_sec`: Dynamic IP block duration in seconds
