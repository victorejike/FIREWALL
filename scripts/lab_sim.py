#!/usr/bin/env python3
"""Safe traffic and attack simulator for testing firewall profiles and IDS detection."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional
from urllib.request import Request, urlopen

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def normal_home_lan(now_ms: int | None = None, count: int = 8) -> List[Dict[str, Any]]:
    """Generate typical home LAN & home-lab benign DNS, HTTPS, and mDNS flows."""
    base = now_ms if now_ms is not None else int(time.time() * 1000)
    templates = [
        ("192.168.1.20", "10.0.0.1", "tcp", 443, 51000, 180),
        ("192.168.1.21", "10.0.0.1", "udp", 53, 52100, 74),
        ("192.168.1.35", "192.168.1.10", "tcp", 22, 49200, 96),
        ("192.168.1.40", "224.0.0.251", "udp", 5353, 5353, 112),
    ]
    events: List[Dict[str, Any]] = []
    for idx in range(max(1, count)):
        src, dst, proto, dport, sport, length = templates[idx % len(templates)]
        events.append({
            "timestamp_ms": base + idx * 5,
            "src_ip": src,
            "dst_ip": dst,
            "protocol": proto,
            "src_port": sport + idx,
            "dst_port": dport,
            "length": length,
            "direction": "inbound",
            "ack": proto == "tcp",
        })
    return events


def telnet_probes(now_ms: int | None = None, count: int = 4) -> List[Dict[str, Any]]:
    """Generate external Telnet (23/tcp) and SMB (445/tcp) scan probes."""
    base = now_ms if now_ms is not None else int(time.time() * 1000)
    ports = [23, 445, 2323, 3389]
    events: List[Dict[str, Any]] = []
    for idx in range(max(1, count)):
        events.append({
            "timestamp_ms": base + idx * 4,
            "src_ip": f"203.0.113.{10 + idx}",
            "dst_ip": "10.0.0.1",
            "protocol": "tcp",
            "src_port": 40000 + idx,
            "dst_port": ports[idx % len(ports)],
            "length": 64,
            "direction": "inbound",
            "syn": True,
        })
    return events


def port_scan(now_ms: int | None = None, count: int = 24, src_ip: str = "198.51.100.77") -> List[Dict[str, Any]]:
    """Simulate TCP SYN horizontal/vertical port scan across distinct ports."""
    base = now_ms if now_ms is not None else int(time.time() * 1000)
    return [
        {
            "timestamp_ms": base + idx * 2,
            "src_ip": src_ip,
            "dst_ip": "10.0.0.1",
            "protocol": "tcp",
            "src_port": 50000 + idx,
            "dst_port": 1000 + idx,
            "length": 60,
            "direction": "inbound",
            "syn": True,
        }
        for idx in range(max(16, count))
    ]


def ssh_brute_force(now_ms: int | None = None, count: int = 16, src_ip: str = "203.0.113.99") -> List[Dict[str, Any]]:
    """Simulate repeated inbound SSH connection attempts targeting TCP port 22."""
    base = now_ms if now_ms is not None else int(time.time() * 1000)
    return [
        {
            "timestamp_ms": base + idx * 3,
            "src_ip": src_ip,
            "dst_ip": "10.0.0.1",
            "protocol": "tcp",
            "src_port": 45000 + idx,
            "dst_port": 22,
            "length": 64,
            "direction": "inbound",
            "syn": True,
        }
        for idx in range(max(10, count))
    ]


def syn_flood(now_ms: int | None = None, count: int = 60, src_ip: str = "198.51.100.200") -> List[Dict[str, Any]]:
    """Simulate a concentrated SYN burst on TCP/443 without ACK flags."""
    base = now_ms if now_ms is not None else int(time.time() * 1000)
    return [
        {
            "timestamp_ms": base + idx,
            "src_ip": src_ip,
            "dst_ip": "10.0.0.1",
            "protocol": "tcp",
            "src_port": 30000 + (idx % 500),
            "dst_port": 443,
            "length": 54,
            "direction": "inbound",
            "syn": True,
            "ack": False,
        }
        for idx in range(max(50, count))
    ]


SCENARIOS = ("normal", "telnet", "port_scan", "ssh_brute", "syn_flood", "all")


def build_scenario(name: str, now_ms: int | None = None) -> List[Dict[str, Any]]:
    base = now_ms if now_ms is not None else int(time.time() * 1000)
    if name == "normal":
        return normal_home_lan(base)
    if name == "telnet":
        return telnet_probes(base)
    if name == "port_scan":
        return port_scan(base)
    if name == "ssh_brute":
        return ssh_brute_force(base)
    if name == "syn_flood":
        return syn_flood(base)
    if name == "all":
        return (
            normal_home_lan(base)
            + telnet_probes(base + 100)
            + port_scan(base + 200)
            + ssh_brute_force(base + 400)
            + syn_flood(base + 600)
        )
    raise ValueError(f"Unknown scenario '{name}'. Expected one of {SCENARIOS}")


def push_to_api(api_url: str, packets: List[Dict[str, Any]], api_key: Optional[str] = None) -> Dict[str, Any]:
    endpoint = api_url.rstrip("/") + "/api/events/ingest"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = Request(endpoint, data=json.dumps({"packets": packets}).encode("utf-8"), headers=headers, method="POST")
    with urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_simulation(
    scenario: str = "all",
    profile: str = "home-lab",
    db_path: str = "logs/firewall.db",
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    packets = build_scenario(scenario)
    if api_url:
        resp = push_to_api(api_url, packets, api_key=api_key)
        return {"mode": "http", "scenario": scenario, "sent": len(packets), "response": resp}

    from middleware.data_processor import FirewallProcessor

    proc = FirewallProcessor(profile_name=profile, db_path=db_path)
    try:
        results = [proc.process_packet_dict(pkt) for pkt in packets]
        summary = proc.storage.get_traffic_summary()
        return {
            "mode": "direct",
            "profile": profile,
            "scenario": scenario,
            "processed": len(results),
            "summary": summary,
        }
    finally:
        proc.close()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Safe traffic & attack simulator for Ejicode Firewall labs.")
    parser.add_argument("--scenario", choices=SCENARIOS, default="all", help="Traffic scenario to replay")
    parser.add_argument("--profile", default="home-lab", help="Profile for direct engine execution")
    parser.add_argument("--db", default="logs/firewall.db", help="SQLite DB path for direct execution")
    parser.add_argument("--target", default=None, help="Live API base URL (e.g. http://127.0.0.1:8765)")
    parser.add_argument("--api-key", default=None, help="Optional X-API-Key header for HTTP ingest")
    args = parser.parse_args(argv)
    out = run_simulation(
        scenario=args.scenario,
        profile=args.profile,
        db_path=args.db,
        api_url=args.target,
        api_key=args.api_key,
    )
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
