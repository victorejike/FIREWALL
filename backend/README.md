# C++ Packet Capture & Inspection Engine (`backend/`)

Zero-external-dependency C++17 packet capture, protocol decoder, and fast-path blocklist filter using Linux `AF_PACKET` sockets (live capture) and offline `.pcap` / synthetic demo feeds.

## Build & Unit Tests

```bash
cd backend
make          # Compiles bin/firewall_capture with -std=c++17 -Wall -Wextra -Werror
make test     # Builds and executes test_packet_parser & test_pcap_reader
```

## Capture Modes

```bash
# 1. Safe unprivileged demo stream (home lab / CI simulation)
./bin/firewall_capture --mode demo --metrics-format json

# 2. Offline .pcap file replay
./bin/firewall_capture --mode pcap --pcap capture.pcap --blocklist blocklist.txt

# 3. Live Linux interface capture (requires root or cap_net_raw)
sudo setcap cap_net_raw,cap_net_admin=eip bin/firewall_capture
./bin/firewall_capture --mode live --iface eth0
```

## NDJSON Packet Output

Each decoded IPv4 Ethernet (or 802.1Q VLAN) frame emits a single-line JSON record:

```json
{"timestamp_ms":1796656954489,"src_ip":"185.220.101.4","dst_ip":"10.0.0.5","src_port":41002,"dst_port":23,"protocol":"tcp","length":54,"ttl":64,"vlan_id":0,"syn":true,"ack":false,"blocked":true}
```
