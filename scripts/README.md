# Operational Scripts & Lab Tools (`scripts/`)

| File | Purpose |
| --- | --- |
| `scripts/check_env.sh` | Non-destructive toolchain (`g++`, `make`, `python3`, `node`) and Linux `nft`/`iptables` check |
| `scripts/install.sh` | Compiles C++ packet inspector, runs C++ unit tests, validates JSON profiles, optional `--install-cli` / `--with-caps` |
| `scripts/start_system.sh` | Starts HTTP/SSE dashboard & API (`--profile`, `--host`, `--port`, `--demo-feed`) |
| `scripts/lab_sim.py` | Safe home-lab simulator (`normal`, `telnet`, `port_scan`, `ssh_brute`, `syn_flood`, `all`) |
| `scripts/setup_home_lab_vlan.py` | Generates custom home-lab VLAN/Docker/WireGuard JSON rulesets |
| `scripts/backup_rules.sh` | Creates timestamped `.tar.gz` snapshot of `config/` and `logs/firewall.db` |
| `scripts/restore_rules.sh` | Validates backup JSON profiles before restoring to workspace |
| `scripts/ejicode-firewall.service` | Systemd service template for API & dashboard |
| `scripts/ejicode-capture.service` | Systemd collector unit streaming live packets to API |
| `scripts/verify_scripts.py` | Verifies shell script syntax, systemd units, Dockerfile, and CLI smoke run |
