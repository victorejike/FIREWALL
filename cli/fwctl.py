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


def _open_processor(args: argparse.Namespace) -> FirewallProcessor:
    return FirewallProcessor(
        profile_name=args.profile,
        db_path=args.db,
        config_dir=Path(args.config_dir),
    )


def _cmd_status(args: argparse.Namespace) -> int:
    backend = detect_firewall_backend()
    proc = _open_processor(args)
    try:
        now_ms = int(time.time() * 1000)
        summary = proc.storage.get_traffic_summary()
        data = {
            "profile": proc.engine.profile,
            "default_inbound": proc.engine.default_inbound,
            "default_outbound": proc.engine.default_outbound,
            "rules_loaded": len(proc.engine.rules),
            "active_bans": len(proc.engine.active_bans(now_ms)),
            "backend": backend["preferred"],
            "available_backends": backend,
            "traffic": summary,
        }
        if args.as_json:
            _emit(data, True)
        else:
            print(f"Firewall Profile : {data['profile']} (inbound={data['default_inbound']}, outbound={data['default_outbound']})")
            print(f"Kernel Backend   : {data['backend']}")
            print(f"Loaded Rules     : {data['rules_loaded']}")
            print(f"Active Bans      : {data['active_bans']}")
            print(
                f"Traffic Events   : total={summary['total_events']} "
                f"allowed={summary['allowed_events']} blocked={summary['blocked_events']} "
                f"unack_alerts={summary['unacknowledged_alerts']}"
            )
    finally:
        proc.close()
    return 0


def _cmd_profiles(args: argparse.Namespace) -> int:
    profiles = list_profiles(Path(args.config_dir))
    if args.as_json:
        _emit({"profiles": profiles, "config_dir": args.config_dir}, True)
    else:
        print("Available firewall profiles:")
        for name in profiles:
            marker = "*" if name == args.profile else " "
            print(f" {marker} {name}")
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    proc = _open_processor(args)
    try:
        if getattr(args, "target_profile", None):
            proc.switch_profile(args.target_profile, actor="fwctl")
        now_ms = int(time.time() * 1000)
        banned_ips = [b["ip"] for b in proc.engine.active_bans(now_ms)]
        dry_run = not bool(args.commit)
        try:
            res = apply_ruleset(proc.engine.export_ruleset(), banned_ips=banned_ips, dry_run=dry_run)
        except PermissionError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.as_json:
            _emit(res, True)
        else:
            mode = "LIVE APPLIED" if res.get("applied") else "DRY-RUN PREVIEW"
            print(f"[{mode}] backend={res['backend']} profile={proc.engine.profile}")
            if res["backend"] == "iptables":
                for line in res["iptables_commands"]:
                    print(f"  {line}")
            else:
                print(res["nftables_script"])
    finally:
        proc.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fwctl",
        description="Manage Ejicode Firewall rules, profiles, live server, and Linux nftables/iptables enforcement.",
    )
    parser.add_argument("--profile", default="default", help="Firewall profile name (default: default)")
    parser.add_argument("--db", default="logs/firewall.db", help="SQLite state database path")
    parser.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR), help="Config profiles directory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON")

    subparsers = parser.add_subparsers(dest="command")

    p_status = subparsers.add_parser("status", help="Show active profile, backend, rule count, and counters")
    p_status.set_defaults(func=_cmd_status)

    p_profiles = subparsers.add_parser("profiles", help="List available firewall configuration profiles")
    p_profiles.set_defaults(func=_cmd_profiles)

    p_apply = subparsers.add_parser("apply", help="Preview or apply ruleset to Linux nftables/iptables")
    p_apply.add_argument("target_profile", nargs="?", help="Optional profile name to switch to before enforcing")
    p_apply.add_argument("--apply", action="store_true", dest="commit", help="Commit rules to host kernel (requires root)")
    p_apply.set_defaults(func=_cmd_apply)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        return _cmd_status(args)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
