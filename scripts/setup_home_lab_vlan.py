#!/usr/bin/env python3
"""Generate a schema-validated custom home-lab firewall ruleset for user VLANs and ports."""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from middleware.config_loader import load_profile, save_ruleset, validate_ruleset  # noqa: E402


def build_home_lab_ruleset(
    mgmt_cidr: str = "10.10.0.0/24",
    docker_cidr: str = "172.18.0.0/16",
    wireguard_port: int = 51820,
    extra_tcp_ports: Optional[List[int]] = None,
    profile_name: str = "home-lab-custom",
) -> Dict[str, Any]:
    """Start from the home-lab base profile and add user-specific VLAN/service rules."""
    ipaddress.ip_network(mgmt_cidr, strict=False)
    ipaddress.ip_network(docker_cidr, strict=False)

    base = load_profile("home-lab")
    base["profile"] = profile_name
    rules: List[Dict[str, Any]] = list(base.get("rules", []))

    rules.extend([
        {
            "id": "allow-custom-mgmt-vlan",
            "name": f"Allow management VLAN {mgmt_cidr}",
            "priority": 8,
            "action": "allow",
            "protocol": "any",
            "src_cidr": str(ipaddress.ip_network(mgmt_cidr, strict=False)),
            "direction": "inbound",
            "enabled": True,
        },
        {
            "id": "allow-custom-docker-bridge",
            "name": f"Allow lab container bridge {docker_cidr}",
            "priority": 12,
            "action": "allow",
            "protocol": "any",
            "src_cidr": str(ipaddress.ip_network(docker_cidr, strict=False)),
            "direction": "inbound",
            "enabled": True,
        },
        {
            "id": "allow-custom-wireguard",
            "name": f"Allow WireGuard VPN on UDP/{wireguard_port}",
            "priority": 18,
            "action": "allow",
            "protocol": "udp",
            "dst_port": int(wireguard_port),
            "direction": "inbound",
            "enabled": True,
        },
    ])

    for idx, port in enumerate(extra_tcp_ports or []):
        rules.append({
            "id": f"allow-lab-tcp-{int(port)}",
            "name": f"Allow lab TCP service port {int(port)}",
            "priority": 28 + idx,
            "action": "allow",
            "protocol": "tcp",
            "dst_port": int(port),
            "direction": "inbound",
            "enabled": True,
        })

    base["rules"] = rules
    validate_ruleset(base)
    return base


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a customized home-lab VLAN/Docker firewall JSON ruleset.")
    parser.add_argument("--mgmt-cidr", default="10.10.0.0/24")
    parser.add_argument("--docker-cidr", default="172.18.0.0/16")
    parser.add_argument("--wireguard-port", type=int, default=51820)
    parser.add_argument("--ports", nargs="*", type=int, default=[8006, 9443], help="Additional TCP ports to expose")
    parser.add_argument("--output", default="", help="Optional JSON file path to write ruleset")
    args = parser.parse_args(argv)

    ruleset = build_home_lab_ruleset(
        mgmt_cidr=args.mgmt_cidr,
        docker_cidr=args.docker_cidr,
        wireguard_port=args.wireguard_port,
        extra_tcp_ports=args.ports,
    )
    if args.output:
        save_ruleset(Path(args.output), ruleset)
        print(f"Wrote schema-validated ruleset to {args.output}")
    else:
        print(json.dumps(ruleset, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
