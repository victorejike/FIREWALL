#!/usr/bin/env python3
"""fwctl: Unified CLI for operating Ejicode Firewall on hosts, home labs, and dev setups."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from middleware.config_loader import DEFAULT_CONFIG_DIR, list_profiles  # noqa: E402
from middleware.data_processor import FirewallProcessor  # noqa: E402
from middleware.system_enforcer import apply_ruleset, detect_firewall_backend  # noqa: E402


def _emit(payload: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=False))
    elif isinstance(payload, str):
        print(payload)
    else:
        print(json.dumps(payload, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fwctl",
        description="Manage Ejicode Firewall rules, profiles, live server, and Linux nftables/iptables enforcement.",
    )
    parser.add_argument("--profile", default="default", help="Firewall profile name (default: default)")
    parser.add_argument("--db", default="logs/firewall.db", help="SQLite state database path")
    parser.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR), help="Config profiles directory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON")
    parser.set_defaults(_subparsers_ready=True)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    backend = detect_firewall_backend()
    _emit(
        {
            "profile": args.profile,
            "backend": backend["preferred"],
            "profiles_available": list_profiles(Path(args.config_dir)),
        },
        args.as_json,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
