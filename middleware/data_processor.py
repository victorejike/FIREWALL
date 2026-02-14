"""Central stream processor uniting rule evaluation, IDS inspection, and SQLite storage."""

import json
from pathlib import Path
import subprocess
import threading
import time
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
        self._subscribers: List[Callable[[Dict[str, Any]], None]] = []

    def subscribe(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        with self._lock:
            self._subscribers = [cb for cb in self._subscribers if cb is not callback]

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

        result = {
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
        with self._lock:
            subs = list(self._subscribers)
        for cb in subs:
            try:
                cb(result)
            except Exception:
                pass
        return result

    def close(self) -> None:
        self.storage.close()

    def consume_ndjson_stream(self, lines: Iterable[str]) -> List[Dict[str, Any]]:
        """Parses NDJSON lines produced by the C++ capture binary and evaluates each packet."""
        results: List[Dict[str, Any]] = []
        for raw_line in lines:
            text = raw_line.strip()
            if not text or not text.startswith("{"):
                continue
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                continue
            if "src_ip" not in payload or "protocol" not in payload:
                continue
            results.append(self.process_packet_dict(payload))
        return results

    def ingest_cpp_capture(
        self,
        binary_path: Path,
        mode: str = "demo",
        iface: str = "",
        pcap_path: str = "",
    ) -> List[Dict[str, Any]]:
        """Invokes the compiled C++ firewall_capture binary and ingests its NDJSON output."""
        cmd = [str(binary_path), "--mode", mode, "--json"]
        if iface:
            cmd.extend(["--iface", iface])
        if pcap_path:
            cmd.extend(["--pcap", pcap_path])

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if not proc.stdout:
            return []
        return self.consume_ndjson_stream(proc.stdout.splitlines())

    def switch_profile(self, profile_name: str, actor: str = "admin") -> Dict[str, Any]:
        ruleset = load_profile(profile_name, self.config_dir)
        now_ms = int(time.time() * 1000)
        with self._lock:
            active_bans = self.storage.list_active_bans(now_ms)
            self.engine = FirewallRuleEngine(ruleset)
            for ban in active_bans:
                rem_sec = max(1, (ban["expires_at_ms"] - now_ms) // 1000)
                self.engine.ban_ip(ban["ip"], now_ms, ttl_sec=int(rem_sec), reason=ban["reason"])
            self.detector = IntrusionDetector(self.engine.thresholds)
            self.storage.record_audit(now_ms, actor, "switch_profile", self.engine.profile)
            return self.engine.export_ruleset()

    def manual_ban_ip(self, ip: str, ttl_sec: int = 900, reason: str = "Manual block", actor: str = "admin") -> None:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self.engine.ban_ip(ip, now_ms=now_ms, ttl_sec=ttl_sec, reason=reason)
            self.storage.save_ban(ip, reason, now_ms, now_ms + max(1, int(ttl_sec)) * 1000)
            self.storage.record_audit(now_ms, actor, "manual_ban", ip, reason)

    def unban_ip(self, ip: str, actor: str = "admin") -> bool:
        now_ms = int(time.time() * 1000)
        with self._lock:
            removed_engine = self.engine.unban_ip(ip)
            removed_store = self.storage.remove_ban(ip)
            if removed_engine or removed_store:
                self.storage.record_audit(now_ms, actor, "unban_ip", ip)
            return removed_engine or removed_store

    def add_rule(self, rule_dict: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        rule = Rule.from_dict(rule_dict)
        now_ms = int(time.time() * 1000)
        with self._lock:
            self.engine.add_rule(rule)
            self.storage.record_audit(now_ms, actor, "add_rule", rule.id, rule.action)
            return rule.to_dict()

    def remove_rule(self, rule_id: str, actor: str = "admin") -> bool:
        now_ms = int(time.time() * 1000)
        with self._lock:
            removed = self.engine.remove_rule(rule_id)
            if removed:
                self.storage.record_audit(now_ms, actor, "remove_rule", rule_id)
            return removed

    def toggle_rule(self, rule_id: str, enabled: Optional[bool] = None, actor: str = "admin") -> Optional[Dict[str, Any]]:
        now_ms = int(time.time() * 1000)
        with self._lock:
            toggled = self.engine.toggle_rule(rule_id, enabled=enabled)
            if toggled:
                self.storage.record_audit(now_ms, actor, "toggle_rule", rule_id, str(toggled.enabled))
                return toggled.to_dict()
            return None

    def export_blocklist_txt(self, output_path: Path) -> int:
        """Writes active banned IPs cleanly to a flat file for the C++ RuleCache fast path."""
        now_ms = int(time.time() * 1000)
        with self._lock:
            bans = self.engine.active_bans(now_ms)
            ips = sorted({entry["ip"] for entry in bans})
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            fh.write("# Auto-generated by ejicode FirewallProcessor\n")
            for ip in ips:
                fh.write(f"{ip}\n")
        return len(ips)


def _pipe_main() -> None:
    import argparse
    import sys
    from urllib.request import Request, urlopen

    parser = argparse.ArgumentParser(description="Ingest NDJSON packets from C++ firewall_capture into SQLite or API.")
    parser.add_argument("--profile", default="default")
    parser.add_argument("--db", default="logs/firewall.db")
    parser.add_argument("--target", default="", help="Optional API base URL (e.g. http://127.0.0.1:8765)")
    parser.add_argument("--api-key", default="")
    args = parser.parse_args()

    if args.target:
        endpoint = args.target.rstrip("/") + "/api/events/ingest"
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped or not stripped.startswith("{"):
                continue
            headers = {"Content-Type": "application/json"}
            if args.api_key:
                headers["X-API-Key"] = args.api_key
            req = Request(endpoint, data=stripped.encode("utf-8"), headers=headers, method="POST")
            with urlopen(req, timeout=5):
                pass
        return

    proc = FirewallProcessor(profile_name=args.profile, db_path=args.db)
    try:
        proc.consume_ndjson_stream(sys.stdin)
    finally:
        proc.close()


if __name__ == "__main__":
    _pipe_main()
