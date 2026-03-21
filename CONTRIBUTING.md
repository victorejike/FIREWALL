# Contributing to Ejicode Firewall

Thank you for contributing! To keep the project lightweight and portable across Linux servers, home labs, and embedded devices, please follow these guidelines:

1. **Zero External Runtime Dependencies:** Keep the core C++17 engine, Python middleware/SDK, Node.js SDK, and web console free of external pip/npm runtime packages.
2. **Test Everything Before Committing:**
   ```bash
   make test
   ```
3. **Never Bypass Safety Defaults:** Any command or API action affecting kernel `nftables` or `iptables` must default to `dry_run=True` unless explicitly overridden.
4. **Schema Validation:** New firewall profiles under `config/profiles/*.json` must pass `middleware/config_loader.py` validation against `config/firewall_rules.schema.json`.
