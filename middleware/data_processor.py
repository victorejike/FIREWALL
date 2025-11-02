"""Central stream processor uniting rule evaluation, IDS inspection, and SQLite storage."""

import json
from pathlib import Path
import threading
from typing import Any, Callable, Dict, Iterable, List, Optional
from .config_loader import DEFAULT_CONFIG_DIR, load_profile
from .ids_detector import IntrusionDetector
from .models import PacketEvent, Rule, SecurityAlert
from .rule_engine import FirewallRuleEngine
from .storage import FirewallStorage


class FirewallProcessor:
    """Thread-safe packet pipeline for live capture streams, API ingest, and simulations."""

    def __init__(
        self,
        profile_name: str = "default",
        db_path: str = "logs/firewall.db",
        config_dir: Path = DEFAULT_CONFIG_DIR,
    ) -> None:
        self.config_dir = Path(config_dir)
        self._lock = threading.Lock()
        ruleset = load_profile(profile_name, self.config_dir)
        self.engine = FirewallRuleEngine(ruleset)
        self.detector = IntrusionDetector(self.engine.thresholds)
        self.storage = FirewallStorage(db_path)

    def process_packet_dict(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        event = PacketEvent.from_dict(raw)
        return self.process_event(event)

    def process_event(self, event: PacketEvent) -> Dict[str, Any]:
        with self._lock:
            decision = self.engine.evaluate(event)
            self.storage.record_event(event, decision)
            alerts: List[SecurityAlert] = self.detector.inspect(event)
            for alert in alerts:
                self.storage.record_alert(alert)
                if alert.auto_blocked:
                    ttl_sec = self.engine.thresholds.auto_block_ttl_sec
                    self.engine.ban_ip(
                        alert.src_ip,
                        now_ms=event.timestamp_ms,
                        ttl_sec=ttl_sec,
                        reason=alert.summary,
                    )
                    self.storage.save_ban(
                        alert.src_ip,
                        alert.summary,
                        event.timestamp_ms,
                        event.timestamp_ms + ttl_sec * 1000,
                    )
                    self.storage.record_audit(
                        event.timestamp_ms,
                        "ids_detector",
                        "auto_ban_ip",
                        alert.src_ip,
                        alert.summary,
                    )

        return {
            "event": {
                "timestamp_ms": event.timestamp_ms,
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "protocol": event.protocol,
                "src_port": event.src_port,
                "dst_port": event.dst_port,
                "length": event.length,
                "direction": event.direction,
            },
            "decision": {
                "action": decision.action,
                "matched_rule_id": decision.matched_rule_id,
                "reason": decision.reason,
                "rate_limited": decision.rate_limited,
            },
            "alerts": [a.to_dict() for a in alerts],
        }

    def close(self) -> None:
        self.storage.close()
