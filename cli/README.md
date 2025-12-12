# `fwctl` Command-Line Interface

`fwctl` operates the Ejicode Firewall rule engine, SQLite telemetry log, Linux `nftables`/`iptables` generator, and live HTTP/SSE dashboard from any terminal.

## Running `fwctl`

Either invoke directly via Python:

```bash
python3 cli/fwctl.py --help
```

Or install editable once in your environment:

```bash
pip install -e .
fwctl --help
```

## Common Workflows

```bash
# Check active profile, detected Linux kernel backend, and counters
fwctl status

# List built-in protection profiles
fwctl profiles

# Safely preview generated nftables/iptables policy (dry-run is the default)
fwctl --profile home-lab apply

# Commit rules to Linux host kernel (requires root / CAP_NET_ADMIN)
sudo fwctl --profile home-lab apply --apply

# Quick allow a LAN subnet or temporarily ban an offending IP
fwctl allow 192.168.1.0/24
fwctl block 203.0.113.50 --ttl 1800 --reason "SSH brute force"
fwctl unban 203.0.113.50

# Simulate safe lab attack & allow traffic into SQLite telemetry
fwctl simulate

# Start the web dashboard and HTTP/SSE API
fwctl --profile home-network serve --host 127.0.0.1 --port 8765
```
