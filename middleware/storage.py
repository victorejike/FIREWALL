"""SQLite persistence store for firewall packet telemetry, IDS alerts, bans, and audit logs."""

import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional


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
