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


def generate_iptables_commands(
    ruleset: Dict[str, Any],
    banned_ips: Optional[List[str]] = None,
) -> List[List[str]]:
    """Builds an ordered list of iptables argv command sequences for safe enforcement."""
    defaults = ruleset.get("defaults") or {}
    in_target = "ACCEPT" if defaults.get("inbound") == "allow" else "DROP"

    cmds: List[List[str]] = [
        ["iptables", "-P", "INPUT", in_target],
        ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
    ]

    for ip in banned_ips or []:
        cmds.append(["iptables", "-A", "INPUT", "-s", str(ip), "-j", "DROP"])

    for rule in sorted(ruleset.get("rules", []), key=lambda r: int(r.get("priority", 100))):
        if not rule.get("enabled", True):
            continue
        if rule.get("direction") not in ("inbound", "both"):
            continue
        cmd = ["iptables", "-A", "INPUT"]
        src = rule.get("src_cidr")
        if src and src not in ("0.0.0.0/0", "*"):
            cmd.extend(["-s", str(src)])
        proto = rule.get("protocol", "any")
        if proto in ("tcp", "udp", "icmp"):
            cmd.extend(["-p", str(proto)])
        port = rule.get("dst_port")
        if proto in ("tcp", "udp") and port is not None and str(port).strip():
            cmd.extend(["--dport", str(port)])
        target = "ACCEPT" if rule.get("action") == "allow" else "DROP"
        if rule.get("action") == "rate_limit":
            pps = max(1, int(rule.get("rate_limit_pps") or 10))
            cmd.extend(["-m", "limit", "--limit", f"{pps}/second"])
            target = "ACCEPT"
        cmd.extend(["-j", target])
        cmds.append(cmd)

    return cmds


def apply_ruleset(
    ruleset: Dict[str, Any],
    banned_ips: Optional[List[str]] = None,
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Generates or applies OS-level firewall rules using the active Linux backend."""
    caps = detect_firewall_backend()
    nft_script = generate_nftables_script(ruleset, banned_ips=banned_ips)
    ipt_cmds = generate_iptables_commands(ruleset, banned_ips=banned_ips)

    if dry_run or caps["preferred"] == "simulation":
        return {
            "applied": False,
            "dry_run": True,
            "backend": caps["preferred"],
            "is_root": caps["is_root"],
            "nftables_script": nft_script,
            "iptables_commands": [" ".join(c) for c in ipt_cmds],
        }

    if not caps["is_root"]:
        raise PermissionError(
            "Applying live kernel firewall rules requires root privileges (run with sudo or use --dry-run)."
        )

    if caps["preferred"] == "nftables":
        subprocess.run([caps["binaries"]["nft"], "-f", "-"], input=nft_script, text=True, check=True)
        return {"applied": True, "dry_run": False, "backend": "nftables"}

    for cmd in ipt_cmds:
        subprocess.run([caps["binaries"]["iptables"], *cmd[1:]], check=True)
    return {"applied": True, "dry_run": False, "backend": "iptables"}
