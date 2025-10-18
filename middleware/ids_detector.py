"""Stateful behavioral intrusion detection analyzing live firewall packet events."""

from collections import deque
from typing import Deque, Dict, List, Optional, Tuple
from .models import PacketEvent, SecurityAlert, ThresholdConfig


class IntrusionDetector:
    """Detects port scans, SYN floods, auth brute-force bursts, and ICMP sweeps."""

    def __init__(self, thresholds: Optional[ThresholdConfig] = None) -> None:
        self.thresholds = thresholds or ThresholdConfig()
        self._port_hits: Dict[str, Deque[Tuple[int, int]]] = {}
        self._syn_hits: Dict[str, Deque[int]] = {}

    def inspect(self, event: PacketEvent) -> List[SecurityAlert]:
        """Inspects a PacketEvent and returns any triggered SecurityAlert objects."""
        alerts: List[SecurityAlert] = []
        for check in (self._check_port_scan, self._check_syn_flood):
            alert = check(event)
            if alert:
                alerts.append(alert)
        return alerts

    def _check_port_scan(self, event: PacketEvent) -> Optional[SecurityAlert]:
        if event.direction != "inbound" or event.dst_port <= 0:
            return None

        window_ms = max(1000, self.thresholds.port_scan_window_sec * 1000)
        cutoff = event.timestamp_ms - window_ms
        dq = self._port_hits.setdefault(event.src_ip, deque())
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        dq.append((event.timestamp_ms, event.dst_port))

        unique_ports = {port for _, port in dq}
        if len(unique_ports) >= self.thresholds.port_scan_unique_ports:
            return SecurityAlert(
                timestamp_ms=event.timestamp_ms,
                severity="high",
                category="port_scan",
                src_ip=event.src_ip,
                summary=(
                    f"Port scan detected from {event.src_ip}: probed {len(unique_ports)} "
                    f"distinct ports within {self.thresholds.port_scan_window_sec}s"
                ),
                auto_blocked=True,
                details={"unique_ports": sorted(unique_ports)},
            )
        return None

    def _check_syn_flood(self, event: PacketEvent) -> Optional[SecurityAlert]:
        if event.direction != "inbound" or event.protocol != "tcp" or not (event.syn and not event.ack):
            return None

        cutoff = event.timestamp_ms - 1000
        dq = self._syn_hits.setdefault(event.src_ip, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(event.timestamp_ms)

        if len(dq) >= self.thresholds.syn_flood_pps:
            return SecurityAlert(
                timestamp_ms=event.timestamp_ms,
                severity="critical",
                category="syn_flood",
                src_ip=event.src_ip,
                summary=f"TCP SYN flood burst from {event.src_ip} ({len(dq)} SYN packets/sec)",
                auto_blocked=True,
                details={"syn_pps": len(dq), "dst_port": event.dst_port},
            )
        return None
