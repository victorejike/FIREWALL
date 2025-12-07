#!/usr/bin/env python3
"""fwctl: Unified CLI for operating Ejicode Firewall on hosts, home labs, and dev setups."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path
from typing import Any, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from middleware.api_server import create_server  # noqa: E402
from middleware.config_loader import DEFAULT_CONFIG_DIR, list_profiles, save_ruleset  # noqa: E402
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


def _cmd_rules(args: argparse.Namespace) -> int:
    proc = _open_processor(args)
    try:
        sub = args.rules_action
        if sub == "list":
            rules = [r.to_dict() for r in proc.engine.rules]
            if args.as_json:
                _emit({"profile": proc.engine.profile, "rules": rules}, True)
            else:
                print(f"Rules for profile '{proc.engine.profile}' ({len(rules)}):")
                for r in rules:
                    state = "ON " if r["enabled"] else "OFF"
                    port = r["dst_port"] if r["dst_port"] is not None else "*"
                    print(f"  [{state}] {r['priority']:>3} {r['id']:<24} {r['action']:<10} {r['protocol']}:{port} src={r['src_cidr'] or '*'}")
            return 0

        if sub == "add":
            rule = proc.add_rule({
                "id": args.id,
                "name": args.name or args.id,
                "priority": args.priority,
                "action": args.action,
                "protocol": args.protocol,
                "dst_port": args.port,
                "src_cidr": args.src,
                "direction": args.direction,
            })
            if args.save:
                save_ruleset(Path(args.save), proc.engine.export_ruleset())
            _emit(rule, args.as_json)
            return 0

        if sub == "remove":
            ok = proc.remove_rule(args.id)
            if not ok:
                print(f"Rule not found: {args.id}", file=sys.stderr)
                return 1
            if args.save:
                save_ruleset(Path(args.save), proc.engine.export_ruleset())
            _emit({"removed": args.id}, args.as_json)
            return 0

        if sub == "toggle":
            res = proc.toggle_rule(args.id)
            if not res:
                print(f"Rule not found: {args.id}", file=sys.stderr)
                return 1
            if args.save:
                save_ruleset(Path(args.save), proc.engine.export_ruleset())
            _emit(res, args.as_json)
            return 0
        return 1
    finally:
        proc.close()


def _cmd_allow(args: argparse.Namespace) -> int:
    try:
        net = ipaddress.ip_network(args.target, strict=False)
    except ValueError as exc:
        print(f"Invalid IP/CIDR '{args.target}': {exc}", file=sys.stderr)
        return 1
    proc = _open_processor(args)
    try:
        if "/" not in args.target:
            proc.unban_ip(str(net.network_address))
        rule = proc.add_rule({
            "id": f"allow-{str(net).replace('/', '_')}",
            "name": f"CLI allow {net}",
            "priority": 15,
            "action": "allow",
            "protocol": args.protocol,
            "dst_port": args.port,
            "src_cidr": str(net),
            "direction": "inbound",
        })
        if args.save:
            save_ruleset(Path(args.save), proc.engine.export_ruleset())
        _emit({"allowed": str(net), "rule": rule}, args.as_json)
        return 0
    finally:
        proc.close()


def _cmd_block(args: argparse.Namespace) -> int:
    try:
        ip = ipaddress.ip_address(args.ip)
    except ValueError as exc:
        print(f"Invalid IP '{args.ip}': {exc}", file=sys.stderr)
        return 1
    proc = _open_processor(args)
    try:
        proc.manual_ban_ip(str(ip), ttl_sec=args.ttl, reason=args.reason)
        _emit({"blocked": str(ip), "ttl_sec": args.ttl, "reason": args.reason}, args.as_json)
        return 0
    finally:
        proc.close()


def _cmd_unban(args: argparse.Namespace) -> int:
    proc = _open_processor(args)
    try:
        removed = proc.unban_ip(args.ip)
        _emit({"ip": args.ip, "unbanned": removed}, args.as_json)
        return 0 if removed else 1
    finally:
        proc.close()


def _cmd_alerts(args: argparse.Namespace) -> int:
    proc = _open_processor(args)
    try:
        if args.ack is not None:
            ok = proc.storage.acknowledge_alert(args.ack)
            _emit({"id": args.ack, "acknowledged": ok}, args.as_json)
            return 0 if ok else 1
        alerts = proc.storage.list_alerts(limit=args.limit, include_ack=not args.unack)
        if args.as_json:
            _emit({"alerts": alerts}, True)
        else:
            print(f"Security alerts ({len(alerts)}):")
            for a in alerts:
                flag = "ACK" if a["acknowledged"] else "NEW"
                print(f"  [{flag}] #{a['id']} {a['severity'].upper()} {a['category']} src={a['src_ip']} - {a['summary']}")
        return 0
    finally:
        proc.close()


def _cmd_events(args: argparse.Namespace) -> int:
    proc = _open_processor(args)
    try:
        events = proc.storage.list_events(limit=args.limit, action=args.action, src_ip=args.src_ip)
        if args.as_json:
            _emit({"events": events}, True)
        else:
            print(f"Packet events ({len(events)}):")
            for ev in events:
                print(
                    f"  {ev['action'].upper():<5} {ev['protocol']:<4} "
                    f"{ev['src_ip']}:{ev['src_port']} -> {ev['dst_ip']}:{ev['dst_port']} ({ev['reason']})"
                )
        return 0
    finally:
        proc.close()


def _cmd_simulate(args: argparse.Namespace) -> int:
    proc = _open_processor(args)
    try:
        cpp_bin = ROOT_DIR / "backend" / "bin" / "firewall_capture"
        if args.use_cpp and cpp_bin.exists():
            results = proc.ingest_cpp_capture(str(cpp_bin), mode="demo")
        else:
            now_ms = int(time.time() * 1000)
            sample = [
                {"timestamp_ms": now_ms, "src_ip": "192.168.1.25", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 443},
                {"timestamp_ms": now_ms + 5, "src_ip": "192.168.1.30", "dst_ip": "10.0.0.1", "protocol": "udp", "dst_port": 53},
                {"timestamp_ms": now_ms + 10, "src_ip": "203.0.113.99", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 23},
            ]
            # Simulated port-scan burst
            for idx in range(18):
                sample.append({
                    "timestamp_ms": now_ms + 20 + idx,
                    "src_ip": "198.51.100.77",
                    "dst_ip": "10.0.0.1",
                    "protocol": "tcp",
                    "dst_port": 3000 + idx,
                    "syn": True,
                })
            results = [proc.process_packet_dict(pkt) for pkt in sample]
        summary = proc.storage.get_traffic_summary()
        payload = {"processed": len(results), "summary": summary}
        _emit(payload, args.as_json)
        return 0
    finally:
        proc.close()


def _cmd_serve(args: argparse.Namespace) -> int:
    server = create_server(
        host=args.host,
        port=args.port,
        profile=args.profile,
        db_path=args.db,
        api_key=args.api_key or None,
    )
    print(f"Ejicode Firewall dashboard & API listening on http://{args.host}:{args.port} (profile={args.profile})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down firewall API server...")
    finally:
        server.shutdown()
        server.server_close()
        server.processor.close()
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

    p_rules = subparsers.add_parser("rules", help="Inspect or modify firewall rules")
    rules_sub = p_rules.add_subparsers(dest="rules_action", required=True)
    p_rlist = rules_sub.add_parser("list", help="List rules in active profile")
    p_rlist.set_defaults(func=_cmd_rules)

    p_radd = rules_sub.add_parser("add", help="Add a firewall rule")
    p_radd.add_argument("--id", required=True, help="Unique rule identifier")
    p_radd.add_argument("--name", default="", help="Human-readable rule description")
    p_radd.add_argument("--action", choices=["allow", "block", "rate_limit"], required=True)
    p_radd.add_argument("--protocol", default="tcp", choices=["tcp", "udp", "icmp", "any"])
    p_radd.add_argument("--port", default=None, help="Destination port or range (e.g. 443 or 8000-8080)")
    p_radd.add_argument("--src", default=None, help="Source IP or CIDR filter")
    p_radd.add_argument("--direction", default="inbound", choices=["inbound", "outbound", "both"])
    p_radd.add_argument("--priority", type=int, default=50)
    p_radd.add_argument("--save", default=None, help="Optional JSON path to persist updated ruleset")
    p_radd.set_defaults(func=_cmd_rules)

    p_rrem = rules_sub.add_parser("remove", help="Remove a rule by ID")
    p_rrem.add_argument("id", help="Rule identifier")
    p_rrem.add_argument("--save", default=None)
    p_rrem.set_defaults(func=_cmd_rules)

    p_rtog = rules_sub.add_parser("toggle", help="Enable or disable a rule by ID")
    p_rtog.add_argument("id", help="Rule identifier")
    p_rtog.add_argument("--save", default=None)
    p_rtog.set_defaults(func=_cmd_rules)

    p_allow = subparsers.add_parser("allow", help="Quick-allow an IP or CIDR subnet")
    p_allow.add_argument("target", help="IP or CIDR (e.g. 192.168.1.0/24)")
    p_allow.add_argument("--protocol", default="any", choices=["tcp", "udp", "icmp", "any"])
    p_allow.add_argument("--port", default=None)
    p_allow.add_argument("--save", default=None)
    p_allow.set_defaults(func=_cmd_allow)

    p_block = subparsers.add_parser("block", help="Dynamically ban an IP address")
    p_block.add_argument("ip", help="IP address to ban")
    p_block.add_argument("--ttl", type=int, default=900, help="Ban duration in seconds (default: 900)")
    p_block.add_argument("--reason", default="Manual block via fwctl")
    p_block.set_defaults(func=_cmd_block)

    p_unban = subparsers.add_parser("unban", help="Lift a dynamic IP ban")
    p_unban.add_argument("ip", help="IP address to unban")
    p_unban.set_defaults(func=_cmd_unban)

    p_alerts = subparsers.add_parser("alerts", help="List or acknowledge IDS security alerts")
    p_alerts.add_argument("--unack", action="store_true", help="Only show unacknowledged alerts")
    p_alerts.add_argument("--ack", type=int, default=None, help="Acknowledge an alert by ID")
    p_alerts.add_argument("--limit", type=int, default=25)
    p_alerts.set_defaults(func=_cmd_alerts)

    p_events = subparsers.add_parser("events", help="Inspect recent inspected packet events")
    p_events.add_argument("--action", choices=["allow", "block"], default=None)
    p_events.add_argument("--src-ip", default=None)
    p_events.add_argument("--limit", type=int, default=25)
    p_events.set_defaults(func=_cmd_events)

    p_sim = subparsers.add_parser("simulate", help="Feed synthetic safe lab/demo traffic through engine")
    p_sim.add_argument("--use-cpp", action="store_true", help="Invoke compiled C++ firewall_capture --mode demo")
    p_sim.set_defaults(func=_cmd_simulate)

    p_serve = subparsers.add_parser("serve", help="Start HTTP/SSE API and interactive web dashboard")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--api-key", default="")
    p_serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        return _cmd_status(args)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
