"""Prometheus text exposition formatter for firewall telemetry."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .data_processor import FirewallProcessor


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def format_prometheus_metrics(processor: "FirewallProcessor") -> str:
    """Render live firewall statistics in Prometheus text exposition v0.0.4 format."""
    summary = processor.storage.get_traffic_summary()
    now_ms = int(time.time() * 1000)
    active_bans = processor.engine.active_bans(now_ms)
    profile = _escape_label(str(processor.engine.profile))

    lines = [
        "# HELP firewall_packets_total Total packets processed by the firewall engine.",
        "# TYPE firewall_packets_total counter",
        f'firewall_packets_total{{action="allow",profile="{profile}"}} {int(summary["allowed_events"])}',
        f'firewall_packets_total{{action="block",profile="{profile}"}} {int(summary["blocked_events"])}',
        "# HELP firewall_bytes_total Total inspected packet bytes.",
        "# TYPE firewall_bytes_total counter",
        f'firewall_bytes_total{{profile="{profile}"}} {int(summary["total_bytes"])}',
        "# HELP firewall_active_bans Current number of active dynamic IP bans.",
        "# TYPE firewall_active_bans gauge",
        f'firewall_active_bans{{profile="{profile}"}} {len(active_bans)}',
        "# HELP firewall_unacknowledged_alerts Unacknowledged IDS security alerts.",
        "# TYPE firewall_unacknowledged_alerts gauge",
        f'firewall_unacknowledged_alerts{{profile="{profile}"}} {int(summary["unacknowledged_alerts"])}',
        "# HELP firewall_rules_loaded Number of firewall rules loaded in active engine.",
        "# TYPE firewall_rules_loaded gauge",
        f'firewall_rules_loaded{{profile="{profile}"}} {len(processor.engine.rules)}',
    ]
    return "\n".join(lines) + "\n"
