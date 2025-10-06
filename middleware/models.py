"""Core domain data models for firewall evaluation, telemetry events, and IDS alerts."""

from dataclasses import asdict, dataclass, field
import ipaddress
from typing import Any, Dict, Optional


@dataclass
class ThresholdConfig:
    port_scan_unique_ports: int = 12
    port_scan_window_sec: int = 10
    syn_flood_pps: int = 150
    brute_force_attempts: int = 10
    auto_block_ttl_sec: int = 900

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "ThresholdConfig":
        raw = data or {}
        return cls(
            port_scan_unique_ports=int(raw.get("port_scan_unique_ports", 12)),
            port_scan_window_sec=int(raw.get("port_scan_window_sec", 10)),
            syn_flood_pps=int(raw.get("syn_flood_pps", 150)),
            brute_force_attempts=int(raw.get("brute_force_attempts", 10)),
            auto_block_ttl_sec=int(raw.get("auto_block_ttl_sec", 900)),
        )


@dataclass
class Rule:
    id: str
    action: str
    direction: str = "inbound"
    protocol: str = "any"
    name: str = ""
    enabled: bool = True
    priority: int = 100
    src_cidr: str = "0.0.0.0/0"
    dst_cidr: Optional[str] = None
    dst_port: Any = None
    rate_limit_pps: Optional[int] = None
    comment: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Rule":
        return cls(
            id=str(data["id"]),
            action=str(data["action"]),
            direction=str(data.get("direction", "inbound")),
            protocol=str(data.get("protocol", "any")),
            name=str(data.get("name", data["id"])),
            enabled=bool(data.get("enabled", True)),
            priority=int(data.get("priority", 100)),
            src_cidr=str(data.get("src_cidr") or "0.0.0.0/0"),
            dst_cidr=data.get("dst_cidr"),
            dst_port=data.get("dst_port"),
            rate_limit_pps=data.get("rate_limit_pps"),
            comment=str(data.get("comment", "")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PacketEvent:
    timestamp_ms: int
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int = 0
    dst_port: int = 0
    length: int = 64
    direction: str = "inbound"
    syn: bool = False
    ack: bool = False
    vlan_id: int = 0

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "PacketEvent":
        return cls(
            timestamp_ms=int(raw.get("timestamp_ms", 0)),
            src_ip=str(raw.get("src_ip", "0.0.0.0")),
            dst_ip=str(raw.get("dst_ip", "0.0.0.0")),
            protocol=str(raw.get("protocol", "unknown")).lower(),
            src_port=int(raw.get("src_port", 0)),
            dst_port=int(raw.get("dst_port", 0)),
            length=int(raw.get("length", 64)),
            direction=str(raw.get("direction", "inbound")).lower(),
            syn=bool(raw.get("syn", False)),
            ack=bool(raw.get("ack", False)),
            vlan_id=int(raw.get("vlan_id", 0)),
        )


@dataclass
class RuleDecision:
    action: str  # "allow" | "block"
    matched_rule_id: str
    reason: str
    rate_limited: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityAlert:
    timestamp_ms: int
    severity: str  # "low" | "medium" | "high" | "critical"
    category: str  # "port_scan" | "syn_flood" | "brute_force" | "icmp_sweep"
    src_ip: str
    summary: str
    auto_blocked: bool = False
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def cidr_matches(cidr: Optional[str], ip_str: str) -> bool:
    """Returns True if cidr is empty/wildcard or contains the given IP address."""
    if not cidr or cidr in ("0.0.0.0/0", "::/0", "*"):
        return True
    try:
        net = ipaddress.ip_network(str(cidr), strict=False)
        addr = ipaddress.ip_address(str(ip_str))
        return addr in net
    except ValueError:
        return False


def port_matches(rule_port: Any, packet_port: int) -> bool:
    """Supports exact int, range '8000-8010', CSV '80,443', or None wildcard."""
    if rule_port is None or rule_port == "":
        return True
    if isinstance(rule_port, int):
        return packet_port == rule_port

    text = str(rule_port).strip()
    if not text:
        return True
    for part in text.split(","):
        token = part.strip()
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            try:
                if int(start_s) <= packet_port <= int(end_s):
                    return True
            except ValueError:
                continue
        else:
            try:
                if packet_port == int(token):
                    return True
            except ValueError:
                continue
    return False
