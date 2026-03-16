# Home Lab Security & VLAN Guide

Run Ejicode Firewall across Proxmox VE nodes, Docker bridge hosts, WireGuard VPN relays, and VLAN-segmented test networks using the `home-lab` profile (`config/profiles/home-lab.json`).

## 1. Customizing Subnets & Lab Services

Generate a schema-validated JSON policy matching your lab management VLAN, Docker network, WireGuard port (`51820/udp`), and exposed web UIs (e.g., Proxmox `8006`, Portainer `9443`):

```bash
python3 scripts/setup_home_lab_vlan.py \
  --mgmt-cidr 10.10.0.0/24 \
  --docker-cidr 172.18.0.0/16 \
  --wireguard-port 51820 \
  --ports 8006 9443 \
  --output config/profiles/my-lab.json
```

Preview the resulting `nftables` / `iptables` policy safely without touching the host kernel:

```bash
python3 cli/fwctl.py --profile my-lab apply
```

## 2. Containerized Lab Sandbox (`docker-compose.lab.yml`)

Run the dashboard plus automatic sample attack replay in isolated containers:

```bash
docker compose -f docker-compose.lab.yml --profile demo up --build
```
