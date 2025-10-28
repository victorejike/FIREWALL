"""Translates firewall rulesets into native Linux nftables or iptables rules."""

import os
import shutil
import subprocess
from typing import Any, Dict, List, Optional


def detect_firewall_backend() -> Dict[str, Any]:
    """Probes host OS for nftables, iptables, and ufw binaries and root privileges."""
    nft_path = shutil.which("nft")
    iptables_path = shutil.which("iptables")
    ufw_path = shutil.which("ufw")
    preferred = "nftables" if nft_path else ("iptables" if iptables_path else "simulation")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return {
        "preferred": preferred,
        "is_root": is_root,
        "binaries": {
            "nft": nft_path,
            "iptables": iptables_path,
            "ufw": ufw_path,
        },
    }


def _nft_verdict(action: str, rule: Dict[str, Any]) -> str:
    if action == "allow":
        return "accept"
    if action == "block":
        return "drop"
    if action == "rate_limit":
        pps = max(1, int(rule.get("rate_limit_pps") or 10))
        return f"limit rate {pps}/second accept"
    return "drop"


def generate_nftables_script(
    ruleset: Dict[str, Any],
    banned_ips: Optional[List[str]] = None,
) -> str:
    """Renders an atomic nftables configuration script for the active firewall ruleset."""
    defaults = ruleset.get("defaults") or {}
    in_policy = "accept" if defaults.get("inbound") == "allow" else "drop"
    out_policy = "accept" if defaults.get("outbound") == "allow" else "drop"

    lines = [
        "#!/usr/sbin/nft -f",
        "table inet ejicode_fw",
        "delete table inet ejicode_fw",
        "table inet ejicode_fw {",
        "  chain input {",
        f"    type filter hook input priority 0; policy {in_policy};",
        "    ct state established,related accept",
        "    iifname \"lo\" accept",
    ]

    for ip in banned_ips or []:
        lines.append(f"    ip saddr {ip} drop")

    sorted_rules = sorted(ruleset.get("rules", []), key=lambda r: int(r.get("priority", 100)))
    for rule in sorted_rules:
        if not rule.get("enabled", True):
            continue
        if rule.get("direction") not in ("inbound", "both"):
            continue
        parts: List[str] = []
        src = rule.get("src_cidr")
        if src and src not in ("0.0.0.0/0", "*"):
            parts.append(f"ip saddr {src}")
        proto = rule.get("protocol", "any")
        port = rule.get("dst_port")
        if proto in ("tcp", "udp"):
            if port is not None and str(port).strip():
                parts.append(f"{proto} dport {{ {port} }}")
            else:
                parts.append(f"meta l4proto {proto}")
        elif proto == "icmp":
            parts.append("meta l4proto icmp")
        parts.append(_nft_verdict(rule.get("action", "block"), rule))
        lines.append(f"    {' '.join(parts)} comment \"{rule.get('id', 'rule')}\"")

    lines.extend([
        "  }",
        "  chain output {",
        f"    type filter hook output priority 0; policy {out_policy};",
        "  }",
        "}",
    ])
    return "\n".join(lines) + "\n"
