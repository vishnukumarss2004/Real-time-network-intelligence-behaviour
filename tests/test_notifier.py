"""
Unit tests for core.storage, core.notifier, and web API (Phase 5)
"""

import time
import pytest
from core.detector import SecurityAlert, AlertSeverity
from core.health import InterfaceHealth, HealthStatus
from core.storage import DatabaseStorage
from core.notifier import AlertNotifier
from web.app import create_app


@pytest.fixture
def temp_storage(tmp_path):
    db_file = tmp_path / "test_rtnis.db"
    return DatabaseStorage(db_path=str(db_file))


def test_storage_save_and_retrieve_alert(temp_storage):
    alert = SecurityAlert(
        alert_id="test-alt-001",
        timestamp=time.time(),
        severity=AlertSeverity.HIGH,
        interface="wlan0",
        rule_name="TEST_RULE",
        reason="HIGH — Test Alert",
        evidence="Observed test evidence.",
        recommended_action="Take test action.",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        dst_port=443
    )

    saved = temp_storage.save_alert(alert)
    assert saved is True

    alerts = temp_storage.get_alerts(limit=10)
    assert len(alerts) == 1
    a = alerts[0]
    assert a["alert_id"] == "test-alt-001"
    assert a["severity"] == "HIGH"
    assert a["acknowledged"] is False

    # Acknowledge
    ack = temp_storage.acknowledge_alert("test-alt-001")
    assert ack is True

    alerts_after = temp_storage.get_alerts(limit=10)
    assert alerts_after[0]["acknowledged"] is True


def test_storage_health_log(temp_storage):
    health = InterfaceHealth(
        interface_name="wlan0",
        status=HealthStatus.GOOD,
        is_connected=True,
        latency_ms=22.5,
        packet_loss_pct=0.0,
        stability_score=99.0
    )
    saved = temp_storage.save_health_snapshot(health)
    assert saved is True

    history = temp_storage.get_health_history("wlan0", limit=10)
    assert len(history) == 1
    assert history[0]["latency_ms"] == 22.5
    assert history[0]["status"] == "GOOD"


def test_alert_notifier_dispatch(temp_storage):
    notifier = AlertNotifier(storage=temp_storage, enable_desktop=False)

    received_alerts = []

    def subscriber(a):
        received_alerts.append(a)

    notifier.subscribe(subscriber)

    alert = SecurityAlert(
        alert_id="test-alt-002",
        timestamp=time.time(),
        severity=AlertSeverity.MEDIUM,
        interface="wlan0",
        rule_name="TEST_MEDIUM",
        reason="MEDIUM — Test",
        evidence="Evidence test",
        recommended_action="Action test"
    )

    notifier.dispatch(alert)

    # Verify subscriber was notified
    assert len(received_alerts) == 1
    assert received_alerts[0].alert_id == "test-alt-002"

    # Verify stored in SQLite
    db_alerts = notifier.get_alert_history()
    assert len(db_alerts) == 1
    assert db_alerts[0]["alert_id"] == "test-alt-002"


def test_web_app_endpoints():
    app, socketio, context = create_app(simulate_capture=True)
    client = app.test_client()

    # 1. GET /
    res_index = client.get("/")
    assert res_index.status_code == 200
    assert b"RTNIS" in res_index.data

    # 2. GET /api/status
    res_status = client.get("/api/status")
    assert res_status.status_code == 200
    data = res_status.get_json()
    assert "mode" in data
    assert "interfaces" in data
    assert "severity_counts" in data

    # 3. POST /api/simulate/anomaly
    res_anomaly = client.post("/api/simulate/anomaly", json={"type": "syn_scan"})
    assert res_anomaly.status_code == 200
    anomaly_data = res_anomaly.get_json()
    assert anomaly_data["success"] is True
    assert anomaly_data["injected_packets"] > 0

    # 4. Clean up controller
    context["controller"].stop()
