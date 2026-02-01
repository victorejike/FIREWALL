#!/usr/bin/env python3
"""Safe traffic and attack simulator for testing firewall profiles and IDS detection."""

from __future__ import annotations

import time
from typing import Any, Dict, List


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
