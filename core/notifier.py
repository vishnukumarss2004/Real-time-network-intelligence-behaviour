"""
RTNIS - Real-Time Network Intelligence System
Module: core/notifier.py
Responsibility: Phase 5 - Real-Time Alert Dispatcher, Desktop Notifications, and History

Features:
- Observer pattern for immediate real-time alert dispatching
- Desktop notifications via Linux notify-send with fallback handling
- Automatic SQLite persistence via DatabaseStorage
- Acknowledgment and resolution tracking
"""

from __future__ import annotations

import sys
import shutil
import subprocess
import threading
from typing import Callable, List, Optional, Dict, Any

from .detector import SecurityAlert, AlertSeverity
from .storage import DatabaseStorage


class AlertNotifier:
    """
    Central dispatcher for real-time security alerts.
    Broadcasts alerts to registered WebSocket handlers, desktop notification daemons,
    and stores events persistently in SQLite.
    """

    def __init__(self, storage: Optional[DatabaseStorage] = None, enable_desktop: bool = True):
        self.storage = storage or DatabaseStorage()
        self.enable_desktop = enable_desktop
        self._subscribers: List[Callable[[SecurityAlert], None]] = []
        self._notify_send_available = (shutil.which("notify-send") is not None)
        self._lock = threading.Lock()

    def subscribe(self, callback: Callable[[SecurityAlert], None]):
        """Register a subscriber callback for real-time alert dispatch."""
        with self._lock:
            self._subscribers.append(callback)

    def dispatch(self, alert: SecurityAlert):
        """
        Immediately dispatch an alert to all registered subscribers,
        trigger desktop notification if enabled, and persist to SQLite.
        """
        # 1. Save to SQLite
        try:
            self.storage.save_alert(alert)
        except Exception as e:
            print(f"[Notifier] Error saving alert to storage: {e}", file=sys.stderr)

        # 2. Trigger desktop notification
        if self.enable_desktop:
            self._send_desktop_notification(alert)

        # 3. Notify all subscribers (e.g. WebSocket / Socket.IO)
        with self._lock:
            subscribers = list(self._subscribers)

        for callback in subscribers:
            try:
                callback(alert)
            except Exception as e:
                print(f"[Notifier] Error invoking subscriber callback: {e}", file=sys.stderr)

    def _send_desktop_notification(self, alert: SecurityAlert):
        """Send a native Linux desktop notification using notify-send if available."""
        if not self._notify_send_available:
            return

        urgency_map = {
            AlertSeverity.LOW: "low",
            AlertSeverity.MEDIUM: "normal",
            AlertSeverity.HIGH: "critical"
        }
        urgency = urgency_map.get(alert.severity, "normal")
        title = f"RTNIS Security Alert [{alert.severity.value}]"
        body = f"{alert.reason}\n\nEvidence: {alert.evidence[:120]}..."

        def _worker():
            try:
                subprocess.run(
                    ["notify-send", "-u", urgency, "-a", "RTNIS", title, body],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2.0
                )
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert as acknowledged in the database."""
        return self.storage.acknowledge_alert(alert_id)

    def get_alert_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent alert history from storage."""
        return self.storage.get_alerts(limit=limit)
