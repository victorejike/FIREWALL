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
