"""
RTNIS - Real-Time Network Intelligence System
Module: core/storage.py
Responsibility: SQLite Persistence for Security Alerts and Health Metric Logs

Features:
- Thread-safe SQLite database manager
- Automatic schema creation with WAL journaling mode
- Storage, querying, and acknowledgment of Security Alerts
- Historical health metrics logging for latency and packet loss trends
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Dict, List, Optional, Any

from .detector import SecurityAlert, AlertSeverity
from .health import InterfaceHealth, HealthStatus


class DatabaseStorage:
    """Thread-safe SQLite storage for RTNIS historical data."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path:
            self.db_path = Path(db_path)
        else:
            self.db_path = Path(__file__).resolve().parent.parent / "rtnis.db"

        self._lock = threading.Lock()
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self):
        """Create necessary database tables if they do not exist."""
        with self._lock, self._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    severity TEXT NOT NULL,
                    interface TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    protocol TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    acknowledged INTEGER DEFAULT 0
                );
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS health_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    interface TEXT NOT NULL,
                    status TEXT NOT NULL,
                    latency_ms REAL,
                    packet_loss_pct REAL,
                    stability_score REAL
                );
            """)

            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_health_interface_time ON health_log(interface, timestamp);")

    def save_alert(self, alert: SecurityAlert) -> bool:
        """Persist a security alert."""
        with self._lock, self._get_connection() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO alerts (
                    alert_id, timestamp, severity, interface, rule_name,
                    reason, evidence, recommended_action, src_ip, dst_ip,
                    protocol, src_port, dst_port, acknowledged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                alert.alert_id,
                alert.timestamp,
                alert.severity.value,
                alert.interface,
                alert.rule_name,
                alert.reason,
                alert.evidence,
                alert.recommended_action,
                alert.src_ip,
                alert.dst_ip,
                alert.protocol,
                alert.src_port,
                alert.dst_port,
                1 if alert.acknowledged else 0
            ))
            return True

    def get_alerts(self, limit: int = 50, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve recent alerts in reverse chronological order."""
        with self._lock, self._get_connection() as conn:
            if severity:
                cursor = conn.execute(
                    "SELECT * FROM alerts WHERE severity = ? ORDER BY timestamp DESC LIMIT ?;",
                    (severity.upper(), limit)
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?;",
                    (limit,)
                )

            rows = cursor.fetchall()
            alerts = []
            for r in rows:
                alerts.append({
                    "alert_id": r["alert_id"],
                    "timestamp": r["timestamp"],
                    "severity": r["severity"],
                    "interface": r["interface"],
                    "rule_name": r["rule_name"],
                    "reason": r["reason"],
                    "evidence": r["evidence"],
                    "recommended_action": r["recommended_action"],
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "protocol": r["protocol"],
                    "src_port": r["src_port"],
                    "dst_port": r["dst_port"],
                    "acknowledged": bool(r["acknowledged"])
                })
            return alerts

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert as acknowledged in the database."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE alert_id = ?;",
                (alert_id,)
            )
            return cursor.rowcount > 0

    def save_health_snapshot(self, health: InterfaceHealth) -> bool:
        """Record an interface health evaluation."""
        with self._lock, self._get_connection() as conn:
            conn.execute("""
                INSERT INTO health_log (
                    timestamp, interface, status, latency_ms, packet_loss_pct, stability_score
                ) VALUES (?, ?, ?, ?, ?, ?);
            """, (
                health.last_evaluated,
                health.interface_name,
                health.status.value,
                health.latency_ms,
                health.packet_loss_pct,
                health.stability_score
            ))
            return True

    def get_health_history(self, interface: str, limit: int = 30) -> List[Dict[str, Any]]:
        """Retrieve recent health measurements for an interface."""
        with self._lock, self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM health_log WHERE interface = ? ORDER BY timestamp DESC LIMIT ?;",
                (interface, limit)
            )
            rows = cursor.fetchall()
            history = []
            for r in rows:
                history.append({
                    "timestamp": r["timestamp"],
                    "interface": r["interface"],
                    "status": r["status"],
                    "latency_ms": r["latency_ms"],
                    "packet_loss_pct": r["packet_loss_pct"],
                    "stability_score": r["stability_score"]
                })
            return list(reversed(history))
