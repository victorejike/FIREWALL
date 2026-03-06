# System Architecture

Ejicode Firewall combines high-speed packet metadata inspection, stateful intrusion detection, safe kernel enforcement generation, embeddable app SDKs, and a real-time web console with zero external runtime dependencies.

## Data Flow

```text
  Network NIC / PCAP / Demo
           |
           v
  +------------------------+     NDJSON      +--------------------------+
  | C++17 firewall_capture | --------------> | middleware.data_processor|
  | Ethernet/VLAN/IPv4/L4  |                 |  - RuleEngine (priority) |
  +------------------------+                 |  - IntrusionDetector     |
                                             |  - SQLite WAL storage    |
  Your Python / Node App                     +------------+-------------+
  +------------------------+   POST /api/events/ingest    |
  | sdk.python / sdk.node  | -----------------------------+
  | CIDR, RateLimit, Probes|                              v
  +------------------------+                 +--------------------------+
                                             | HTTP/SSE api_server      |
     Linux Host / Router                     |  - /api/* & /api/stream  |
  +------------------------+   nft / ipt     |  - /metrics (Prometheus) |
  | system_enforcer.py     | <-------------- |  - Web Console (frontend) |
  | (dry-run by default)   |                 +--------------------------+
  +------------------------+
```

## Layer Responsibilities

1. **`backend/` (C++17):** Decodes Ethernet II, 802.1Q VLAN tags, IPv4 headers, and TCP/UDP/ICMP ports/flags via raw `AF_PACKET` sockets, `.pcap` files, or built-in demo frames.
2. **`middleware/` (Python 3):** Evaluates JSON profiles (`config/profiles/*.json`), detects port scans / SYN floods / SSH brute force / ICMP sweeps, records SQLite telemetry, serves REST + SSE APIs, and generates `nftables`/`iptables` scripts.
3. **`sdk/` (Python & Node.js):** Lightweight WSGI/ASGI/Express/HTTP middleware for application-layer protection inside developers' own services.
4. **`cli/` & `frontend/`:** `fwctl` terminal control and a zero-build dark-mode dashboard.
