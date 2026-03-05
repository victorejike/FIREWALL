# Firewall Middleware Engine (`middleware/`)

Pure standard-library Python package powering rule matching, intrusion detection, persistence, HTTP/SSE telemetry, Prometheus metrics, and Linux kernel firewall enforcement.

## Modules

- `config_loader.py`: Validates JSON rulesets and loads built-in profiles cleanly.
- `rule_engine.py`: Priority-sorted rule matcher (CIDR, protocol, port/range, direction) + dynamic TTL ban table.
- `rate_limiter.py`: Thread-safe sliding-window per-source rate limiter.
- `ids_detector.py`: Stateful detection of port scans, SYN floods, SSH/RDP brute-force, and ICMP sweeps with cooldown deduplication.
- `storage.py`: Thread-safe SQLite WAL backend (`packet_events`, `security_alerts`, `dynamic_bans`, `audit_log`).
- `system_enforcer.py`: Generates Linux `nftables` or `iptables` scripts (`dry_run=True` default).
- `data_processor.py`: Orchestrates NDJSON packet streams, C++ capture subprocesses, IDS alerts, and SSE fan-out.
- `api_server.py`: REST + Server-Sent Events HTTP API and static UI server.
- `prometheus_exporter.py`: Exposition formatter powering `GET /metrics`.
