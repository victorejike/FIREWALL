"""SQLite persistence store for firewall packet telemetry, IDS alerts, bans, and audit logs."""

import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional
from .models import PacketEvent, RuleDecision, SecurityAlert


class FirewallStorage:
    """Thread-safe SQLite store supporting in-memory test runs and disk databases."""

    def __init__(self, db_path: str = "logs/firewall.db") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            if self.db_path != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS packet_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_ms INTEGER NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    src_port INTEGER DEFAULT 0,
                    dst_port INTEGER DEFAULT 0,
                    length INTEGER DEFAULT 0,
                    direction TEXT NOT NULL,
                    action TEXT NOT NULL,
                    matched_rule_id TEXT NOT NULL,
                    reason TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON packet_events(timestamp_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_events_src ON packet_events(src_ip);

                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_ms INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    auto_blocked INTEGER DEFAULT 0,
                    acknowledged INTEGER DEFAULT 0,
                    details_json TEXT DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON security_alerts(timestamp_ms DESC);

                CREATE TABLE IF NOT EXISTS dynamic_bans (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    banned_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_ms INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT DEFAULT ''
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record_event(self, event: PacketEvent, decision: RuleDecision) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO packet_events (
                    timestamp_ms, src_ip, dst_ip, protocol, src_port, dst_port,
                    length, direction, action, matched_rule_id, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp_ms,
                    event.src_ip,
                    event.dst_ip,
                    event.protocol,
                    event.src_port,
                    event.dst_port,
                    event.length,
                    event.direction,
                    decision.action,
                    decision.matched_rule_id,
                    decision.reason,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_events(
        self,
        limit: int = 50,
        offset: int = 0,
        action: Optional[str] = None,
        src_ip: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if action in ("allow", "block"):
            clauses.append("action = ?")
            params.append(action)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = min(500, max(1, int(limit)))
        safe_offset = max(0, int(offset))
        params.extend([safe_limit, safe_offset])

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM packet_events
                {where}
                ORDER BY timestamp_ms DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def record_alert(self, alert: SecurityAlert) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO security_alerts (
                    timestamp_ms, severity, category, src_ip, summary,
                    auto_blocked, acknowledged, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    alert.timestamp_ms,
                    alert.severity,
                    alert.category,
                    alert.src_ip,
                    alert.summary,
                    1 if alert.auto_blocked else 0,
                    json.dumps(alert.details or {}),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def acknowledge_alert(self, alert_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE security_alerts SET acknowledged = 1 WHERE id = ?",
                (int(alert_id),),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def list_alerts(self, limit: int = 50, include_ack: bool = True) -> List[Dict[str, Any]]:
        safe_limit = min(500, max(1, int(limit)))
        where = "" if include_ack else "WHERE acknowledged = 0"
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM security_alerts
                {where}
                ORDER BY timestamp_ms DESC, id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["auto_blocked"] = bool(item["auto_blocked"])
            item["acknowledged"] = bool(item["acknowledged"])
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except json.JSONDecodeError:
                item["details"] = {}
            result.append(item)
        return result

    def record_audit(self, timestamp_ms: int, actor: str, action: str, target: str, details: str = "") -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO audit_log (timestamp_ms, actor, action, target, details)
                VALUES (?, ?, ?, ?, ?)
                """,
                (timestamp_ms, actor, action, target, details),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_traffic_summary(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END), 0) AS allowed_events,
                    COALESCE(SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END), 0) AS blocked_events,
                    COALESCE(SUM(length), 0) AS total_bytes
                FROM packet_events
                """
            ).fetchone()
            alert_row = self._conn.execute(
                "SELECT COUNT(*) AS unack_alerts FROM security_alerts WHERE acknowledged = 0"
            ).fetchone()
        summary = dict(row)
        summary["unacknowledged_alerts"] = int(alert_row["unack_alerts"])
        return summary

    def top_blocked_sources(self, limit: int = 10) -> List[Dict[str, Any]]:
        safe_limit = min(100, max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT src_ip, COUNT(*) AS blocked_count
                FROM packet_events
                WHERE action = 'block'
                GROUP BY src_ip
                ORDER BY blocked_count DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def save_ban(self, ip: str, reason: str, banned_at_ms: int, expires_at_ms: int) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO dynamic_bans (ip, reason, banned_at_ms, expires_at_ms)
                VALUES (?, ?, ?, ?)
                """,
                (ip, reason, banned_at_ms, expires_at_ms),
            )
            self._conn.commit()

    def remove_ban(self, ip: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM dynamic_bans WHERE ip = ?", (ip,))
            self._conn.commit()
            return cur.rowcount > 0

    def list_active_bans(self, now_ms: int) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM dynamic_bans WHERE expires_at_ms > ? ORDER BY banned_at_ms DESC",
                (now_ms,),
            ).fetchall()
        return [dict(r) for r in rows]

    def purge_expired_bans(self, now_ms: int) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM dynamic_bans WHERE expires_at_ms <= ?", (now_ms,))
            self._conn.commit()
            return int(cur.rowcount)

    def list_audit_log(self, limit: int = 50) -> List[Dict[str, Any]]:
        safe_limit = min(500, max(1, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY timestamp_ms DESC, id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]
