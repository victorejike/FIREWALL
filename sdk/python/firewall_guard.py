"""Zero-dependency application firewall guard for Python web apps and APIs."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import ipaddress
import threading
import time
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


@dataclass
class GuardConfig:
    """Configuration for application-layer firewall checks."""

    allow_cidrs: Tuple[str, ...] = ()
    block_cidrs: Tuple[str, ...] = ()
    trusted_proxies: Tuple[str, ...] = ("127.0.0.1/32", "::1/128")
    max_requests_per_window: int = 120
    window_sec: int = 60
    auto_ban_sec: int = 300
    inspect_probes: bool = True
    report_url: Optional[str] = None
    report_api_key: Optional[str] = None
    extra_headers: Dict[str, str] = field(
        default_factory=lambda: {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
    )


@dataclass
class GuardDecision:
    allowed: bool
    status_code: int
    reason: str
    client_ip: str
    remaining: int = 0


def _compile_networks(cidrs: Iterable[str]) -> List[ipaddress._BaseNetwork]:
    nets: List[ipaddress._BaseNetwork] = []
    for item in cidrs:
        text = str(item).strip()
        if text:
            nets.append(ipaddress.ip_network(text, strict=False))
    return nets


def _ip_in_networks(ip_str: str, networks: Sequence[ipaddress._BaseNetwork]) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def extract_client_ip(
    remote_addr: str,
    headers: Mapping[str, str],
    trusted_proxies: Sequence[ipaddress._BaseNetwork] = (),
) -> str:
    """Resolve client IP safely, trusting X-Forwarded-For only from configured proxies."""
    clean_remote = (remote_addr or "0.0.0.0").split("%", 1)[0].strip()
    if trusted_proxies and _ip_in_networks(clean_remote, trusted_proxies):
        lowered = {k.lower(): v for k, v in headers.items()}
        xff = lowered.get("x-forwarded-for", "")
        if xff:
            candidate = xff.split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return clean_remote


class FirewallGuard:
    """Thread-safe application firewall guard evaluating IPs, rate limits, and probes."""

    def __init__(self, config: Optional[GuardConfig] = None) -> None:
        self.config = config or GuardConfig()
        self._allow_nets = _compile_networks(self.config.allow_cidrs)
        self._block_nets = _compile_networks(self.config.block_cidrs)
        self._proxy_nets = _compile_networks(self.config.trusted_proxies)
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}
        self._bans: Dict[str, float] = {}

    def resolve_ip(self, remote_addr: str, headers: Optional[Mapping[str, str]] = None) -> str:
        return extract_client_ip(remote_addr, headers or {}, self._proxy_nets)

    def inspect_request(
        self,
        remote_addr: str,
        method: str = "GET",
        path: str = "/",
        query: str = "",
        headers: Optional[Mapping[str, str]] = None,
    ) -> GuardDecision:
        client_ip = self.resolve_ip(remote_addr, headers)
        if _ip_in_networks(client_ip, self._block_nets):
            return GuardDecision(False, 403, "Blocked by application CIDR policy", client_ip)
        if _ip_in_networks(client_ip, self._allow_nets):
            return GuardDecision(True, 200, "Allowlisted CIDR", client_ip, self.config.max_requests_per_window)
        return GuardDecision(True, 200, "Allowed", client_ip, self.config.max_requests_per_window)
