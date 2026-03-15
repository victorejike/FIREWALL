# Home Network Deployment Guide

Protect your home Wi-Fi / wired LAN, NAS, media box, or Raspberry Pi gateway using the built-in `home-network` profile (`config/profiles/home-network.json`).

## What the `home-network` Profile Does

- **Allows Local LAN Devices:** Permits trusted RFC1918 traffic (`192.168.0.0/16`, `10.0.0.0/8`) so printers, Home Assistant, SMB file shares on LAN, and SSH between family machines work smoothly.
- **Permits Essential Discovery & DNS:** Allows local mDNS (`5353/udp`) and DNS (`53/udp`).
- **Drops Exposed Risky Services:** Blocks unsolicited external probes on Telnet (`23`), SMB (`445`), and RDP (`3389`).
- **Auto-Bans Scanners:** Triggers dynamic IP bans if an external client sweeps multiple ports or hammers SSH (`22/tcp`).

## Quick Setup on a Home Server or Raspberry Pi

```bash
bash scripts/install.sh
bash scripts/start_system.sh --profile home-network --port 8765
```

Open `http://127.0.0.1:8765` (or via SSH port forward `ssh -L 8765:127.0.0.1:8765 pi@192.168.1.10`) to monitor household network events in real time.

## Live Capture & Router Checklist

1. Find your active wired or Wi-Fi interface name (`eth0`, `wlan0`, `enp3s0`):
   ```bash
   ip -brief link
   ```
2. Stream live packets from the C++ inspector into the running dashboard:
   ```bash
   sudo ./backend/bin/firewall_capture --mode live --iface eth0 --json \
     | python3 -m middleware.data_processor --target http://127.0.0.1:8765
   ```
3. Allow your exact router/NAS subnet and verify the `nftables` output safely:
   ```bash
   python3 cli/fwctl.py --profile home-network allow 192.168.1.0/24
   python3 cli/fwctl.py --profile home-network apply
   ```
4. Apply kernel enforcement only after confirming your SSH/LAN rule appears cleanly:
   ```bash
   sudo python3 cli/fwctl.py --profile home-network apply --apply
   ```
