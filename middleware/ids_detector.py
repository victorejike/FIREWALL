"""Stateful behavioral intrusion detection analyzing live firewall packet events."""

from collections import deque
from typing import Deque, Dict, List, Optional, Tuple
from .models import PacketEvent, SecurityAlert, ThresholdConfig


AUTH_SENSITIVE_PORTS = {22, 3389, 5900}


class IntrusionDetector:
    """Detects port scans, SYN floods, auth brute-force bursts, and ICMP sweeps."""

    def __init__(
        self,
        thresholds: Optional[ThresholdConfig] = None,
        alert_cooldown_sec: int = 30,
    ) -> None:
        self.thresholds = thresholds or ThresholdConfig()
        self.alert_cooldown_ms = max(0, int(alert_cooldown_sec) * 1000)
        self._port_hits: Dict[str, Deque[Tuple[int, int]]] = {}
        self._syn_hits: Dict[str, Deque[int]] = {}
        self._auth_hits: Dict[Tuple[str, int], Deque[int]] = {}
        self._icmp_hits: Dict[str, Deque[Tuple[int, str]]] = {}
        self._last_alerted: Dict[Tuple[str, str], int] = {}

    def inspect(self, event: PacketEvent) -> List[SecurityAlert]:
        """Inspects a PacketEvent and returns deduplicated triggered SecurityAlert objects."""
        alerts: List[SecurityAlert] = []
        for check in (
            self._check_port_scan,
            self._check_syn_flood,
            self._check_brute_force,
            self._check_icmp_sweep,
        ):
            alert = check(event)
            if not alert:
                continue
            dedup_key = (alert.category, alert.src_ip)
            last_ts = self._last_alerted.get(dedup_key)
            if last_ts is not None and (event.timestamp_ms - last_ts) < self.alert_cooldown_ms:
                continue
            self._last_alerted[dedup_key] = event.timestamp_ms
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

    def _check_brute_force(self, event: PacketEvent) -> Optional[SecurityAlert]:
        if (
            event.direction != "inbound"
            or event.protocol != "tcp"
            or event.dst_port not in AUTH_SENSITIVE_PORTS
            or not (event.syn and not event.ack)
        ):
            return None

        window_ms = 60_000
        cutoff = event.timestamp_ms - window_ms
        key = (event.src_ip, event.dst_port)
        dq = self._auth_hits.setdefault(key, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(event.timestamp_ms)

        if len(dq) >= self.thresholds.brute_force_attempts:
            return SecurityAlert(
                timestamp_ms=event.timestamp_ms,
                severity="high",
                category="brute_force",
                src_ip=event.src_ip,
                summary=(
                    f"Repeated auth connection attempts from {event.src_ip} on port "
                    f"{event.dst_port} ({len(dq)} hits / 60s)"
                ),
                auto_blocked=True,
                details={"dst_port": event.dst_port, "attempts": len(dq)},
            )
        return None

    def _check_icmp_sweep(self, event: PacketEvent) -> Optional[SecurityAlert]:
        if event.direction != "inbound" or event.protocol != "icmp":
            return None

        cutoff = event.timestamp_ms - 10_000
        dq = self._icmp_hits.setdefault(event.src_ip, deque())
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        dq.append((event.timestamp_ms, event.dst_ip))

        unique_targets = {dst for _, dst in dq}
        if len(dq) >= 25 or len(unique_targets) >= 5:
            return SecurityAlert(
                timestamp_ms=event.timestamp_ms,
                severity="medium",
                category="icmp_sweep",
                src_ip=event.src_ip,
                summary=(
                    f"ICMP recon/sweep from {event.src_ip} "
                    f"({len(dq)} probes across {len(unique_targets)} targets)"
                ),
                auto_blocked=False,
                details={"probes": len(dq), "unique_targets": len(unique_targets)},
            )
        return None
