"""
RTNIS - Real-Time Network Intelligence System
Module: web/app.py
Responsibility: Phase 5 - Flask & Flask-SocketIO Web Dashboard Backend

Features:
- WebSocket live telemetry stream (bandwidth, packet rates, active flows, health scores)
- Immediate WebSocket push for security alerts as soon as detected
- REST API for alert querying, acknowledgment, and controlled anomaly simulations
- Background telemetry broadcast thread
"""

from __future__ import annotations

import os
import sys
import time
import threading
from pathlib import Path
from typing import Dict, Any, Optional

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit

# Ensure project root in sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.interfaces import InterfaceMonitor
from core.flows import FlowTracker, PROTOCOL_ROLES
from core.capture import PacketCaptureController
from core.health import HealthEvaluator, HealthStatus, run_controlled_download_test
from core.detector import AnomalyDetector, SecurityAlert, AlertSeverity
from core.storage import DatabaseStorage
from core.notifier import AlertNotifier
from config import DEFAULT_CONFIG, NetworkConfig


# =====================================================================
# Application Factory
# =====================================================================

def create_app(
    config: Optional[NetworkConfig] = None,
    simulate_capture: bool = False,
    target_interface: Optional[str] = None
) -> Tuple[Flask, SocketIO, Dict[str, Any]]:
    """Initialize and configure RTNIS Flask-SocketIO application."""
    app_config = config or DEFAULT_CONFIG

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = "rtnis-secret-key-2026"

    # Initialize SocketIO with cross-origin support
    socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

    # Core system components
    storage = DatabaseStorage()
    notifier = AlertNotifier(storage=storage)
    monitor = InterfaceMonitor()
    comp = monitor.compare_ethernet_and_wifi()
    iface = target_interface or comp.active_primary or "wlan0"

    tracker = FlowTracker(local_ips=monitor.get_local_ip_addresses())
    detector = AnomalyDetector(config=app_config)
    evaluator = HealthEvaluator(config=app_config)
    controller = PacketCaptureController(tracker, interface=iface)

    # Wire detector and notifier together
    orig_process = tracker.process_packet

    def _pipeline(pkt, iface_name):
        meta = orig_process(pkt, iface_name)
        if meta:
            new_alerts = detector.inspect_packet(meta)
            for alert in new_alerts:
                notifier.dispatch(alert)
        return meta

    tracker.process_packet = _pipeline

    # WebSocket alert forwarder: immediately push alerts to browser clients
    def _on_alert_dispatched(alert: SecurityAlert):
        socketio.emit("security_alert", alert.to_dict())

    notifier.subscribe(_on_alert_dispatched)

    # Start capture / simulation
    if simulate_capture:
        controller.start_simulation()
    else:
        success = controller.start_live(iface)
        if not success:
            print("[Web App] Unprivileged capture fallback: activating SyntheticTrafficGenerator")
            controller.start_simulation()

    # -----------------------------------------------------------------
    # Background Telemetry Thread (1.0s interval broadcast)
    # -----------------------------------------------------------------
    _telemetry_running = True

    def _telemetry_worker():
        while _telemetry_running:
            time.sleep(app_config.sample_interval)
            try:
                snapshots = monitor.get_all_interfaces()
                comparison = monitor.compare_ethernet_and_wifi()
                primary_iface = comparison.active_primary or iface

                # Health evaluation
                health_dict = {}
                for name, snap in snapshots.items():
                    health_dict[name] = evaluator.evaluate_interface(snap).to_dict()

                # Flow distribution & top flows
                dist = tracker.get_protocol_distribution()
                flows = [f.to_dict() for f in tracker.get_active_flows(limit=15)]
                recent_pkts = [p.to_dict() for p in tracker.get_recent_packets(limit=8)]

                is_live = controller.mode == "LIVE"
                if is_live:
                    mode_display = "LIVE (Real Network Raw Capture)"
                elif simulate_capture:
                    mode_display = "SIMULATED"
                else:
                    mode_display = "REAL INTERFACES (Packet Sniffing Restricted)"

                payload = {
                    "timestamp": time.time(),
                    "time_str": time.strftime("%H:%M:%S"),
                    "mode": mode_display,
                    "is_live": is_live,
                    "permission_warning": controller.error_message if (not is_live and not simulate_capture) else None,
                    "primary_interface": primary_iface,
                    "interfaces": {k: v.to_dict() for k, v in snapshots.items()},
                    "health": health_dict,
                    "distribution": dist,
                    "flows": flows,
                    "recent_packets": recent_pkts,
                    "severity_counts": detector.get_severity_counts()
                }

                socketio.emit("telemetry_update", payload)
            except Exception as e:
                pass

    telemetry_thread = threading.Thread(target=_telemetry_worker, name="TelemetryWorker", daemon=True)
    telemetry_thread.start()

    # -----------------------------------------------------------------
    # REST API Endpoints
    # -----------------------------------------------------------------

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/status")
    def api_status():
        comp = monitor.compare_ethernet_and_wifi()
        is_live = controller.mode == "LIVE"
        return jsonify({
            "mode": "LIVE" if is_live else ("SIMULATED" if simulate_capture else "REAL_INTERFACES_RESTRICTED"),
            "is_live": is_live,
            "permission_warning": controller.error_message if (not is_live and not simulate_capture) else None,
            "primary_interface": comp.active_primary,
            "interfaces": list(monitor.get_all_interfaces().keys()),
            "severity_counts": detector.get_severity_counts(),
            "protocol_roles": PROTOCOL_ROLES
        })

    @app.route("/api/alerts")
    def api_alerts():
        limit = request.args.get("limit", 50, type=int)
        severity = request.args.get("severity", None)
        alerts = storage.get_alerts(limit=limit, severity=severity)
        return jsonify(alerts)

    @app.route("/api/alerts/<alert_id>/ack", methods=["POST"])
    def api_acknowledge_alert(alert_id: str):
        success = notifier.acknowledge_alert(alert_id)
        detector.acknowledge_alert(alert_id)
        return jsonify({"success": success, "alert_id": alert_id})

    @app.route("/api/simulate/anomaly", methods=["POST"])
    def api_simulate_anomaly():
        data = request.get_json(silent=True) or {}
        anomaly_type = data.get("type", "syn_scan")
        injected = controller.inject_synthetic_anomaly(anomaly_type)
        return jsonify({
            "success": True,
            "injected_packets": injected,
            "type": anomaly_type
        })

    @app.route("/api/speedtest", methods=["POST"])
    def api_speedtest():
        res = run_controlled_download_test()
        return jsonify(res)

    context = {
        "monitor": monitor,
        "tracker": tracker,
        "detector": detector,
        "evaluator": evaluator,
        "controller": controller,
        "notifier": notifier,
        "storage": storage
    }

    return app, socketio, context
