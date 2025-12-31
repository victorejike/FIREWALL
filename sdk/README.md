# Ejicode Firewall Application SDKs

Embed Ejicode Firewall protections directly inside your Python or Node.js application process in addition to host-level `nftables`/`iptables` enforcement.

| Layer | Component | Protects Against |
| --- | --- | --- |
| **Host / Kernel** | `middleware/system_enforcer.py` + `backend/firewall_capture` | Port scans, SYN floods, telnet/SMB probes, unauthorized inbound ports |
| **Python App SDK** | `sdk/python/firewall_guard.py` (`WSGI` / `ASGI`) | HTTP request floods, scanner UAs, path traversal, `.env`/SQLi probes |
| **Node.js App SDK** | `sdk/node/firewallGuard.mjs` (`Express` / `node:http`) | API abuse, CIDR blocks behind reverse proxies, exploit probes |

## Sending SDK Telemetry to the Firewall Dashboard

Pass `report_url="http://127.0.0.1:8765/api/events/ingest"` (Python) or `reportUrl: "http://127.0.0.1:8765/api/events/ingest"` (Node) so every allowed or blocked HTTP client IP is logged alongside host packet captures.
