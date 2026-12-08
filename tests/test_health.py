"""
Unit tests for core.health module (Phase 3)
"""

import pytest
from unittest.mock import MagicMock, patch
from core.interfaces import InterfaceSnapshot, BandwidthRate
from core.health import (
    HealthStatus,
    InterfaceHealth,
    HealthEvaluator,
    QualityProber,
    ProbeSample
)
from config import NetworkConfig


@pytest.fixture
def custom_config():
    return NetworkConfig(
        health_probe_hosts=["1.1.1.1"],
        latency_thresholds={"good_ms": 50.0, "fair_ms": 150.0, "poor_ms": 300.0},
        packet_loss_thresholds={"good_pct": 1.0, "fair_pct": 5.0, "poor_pct": 15.0}
    )


def test_disconnected_interface_down(custom_config):
    evaluator = HealthEvaluator(config=custom_config)
    snap = InterfaceSnapshot(
        name="eno1",
        media_type="ethernet",
        status="DOWN",
        is_up=False,
        speed_mbps=0,
        mtu=1500
    )
    health = evaluator.evaluate_interface(snap)
    assert health.status == HealthStatus.DISCONNECTED
    assert health.is_connected is False
    assert health.stability_score == 0.0
    assert any("DOWN" in r for r in health.reasons)


def test_disconnected_no_ip(custom_config):
    evaluator = HealthEvaluator(config=custom_config)
    snap = InterfaceSnapshot(
        name="eno1",
        media_type="ethernet",
        status="UP",
        is_up=True,
        speed_mbps=1000,
        mtu=1500,
        ipv4_addresses=[],
        ipv6_addresses=[]
    )
    health = evaluator.evaluate_interface(snap)
    assert health.status == HealthStatus.DISCONNECTED
    assert health.is_connected is False
    assert any("no IP" in r for r in health.reasons)


def test_good_health_classification(custom_config):
    evaluator = HealthEvaluator(config=custom_config)
    # Mock probe to return 20ms
    evaluator.prober.execute_probe = MagicMock(return_value=ProbeSample(
        timestamp=1000.0,
        target="1.1.1.1",
        rtt_ms=20.0,
        success=True
    ))

    snap = InterfaceSnapshot(
        name="wlan0",
        media_type="wifi",
        status="UP",
        is_up=True,
        speed_mbps=150,
        mtu=1500,
        ipv4_addresses=["10.223.1.72"],
        default_gateway="10.223.1.199",
        has_default_gateway=True,
        rate=BandwidthRate(download_mbps=5.0, upload_mbps=1.0)
    )

    health = evaluator.evaluate_interface(snap)
    assert health.status == HealthStatus.GOOD
    assert health.is_connected is True
    assert health.latency_ms == 20.0
    assert health.packet_loss_pct == 0.0
    assert health.stability_score >= 85.0


def test_fair_health_elevated_latency(custom_config):
    evaluator = HealthEvaluator(config=custom_config)
    # Mock probe to return 180ms (exceeds fair threshold of 150ms)
    evaluator.prober.execute_probe = MagicMock(return_value=ProbeSample(
        timestamp=1000.0,
        target="1.1.1.1",
        rtt_ms=180.0,
        success=True
    ))

    snap = InterfaceSnapshot(
        name="wlan0",
        media_type="wifi",
        status="UP",
        is_up=True,
        speed_mbps=150,
        mtu=1500,
        ipv4_addresses=["10.223.1.72"],
        rate=BandwidthRate()
    )

    health = evaluator.evaluate_interface(snap)
    assert health.status == HealthStatus.FAIR
    assert health.latency_ms == 180.0
    assert any("latency" in r.lower() for r in health.reasons)


def test_poor_health_critical_latency(custom_config):
    evaluator = HealthEvaluator(config=custom_config)
    # Mock probe to return 450ms (exceeds poor threshold of 300ms)
    evaluator.prober.execute_probe = MagicMock(return_value=ProbeSample(
        timestamp=1000.0,
        target="1.1.1.1",
        rtt_ms=450.0,
        success=True
    ))

    snap = InterfaceSnapshot(
        name="wlan0",
        media_type="wifi",
        status="UP",
        is_up=True,
        speed_mbps=150,
        mtu=1500,
        ipv4_addresses=["10.223.1.72"],
        rate=BandwidthRate()
    )

    health = evaluator.evaluate_interface(snap)
    assert health.status == HealthStatus.POOR
    assert health.latency_ms == 450.0
    assert health.stability_score < 70.0


def test_jitter_calculation(custom_config):
    evaluator = HealthEvaluator(config=custom_config)

    snap = InterfaceSnapshot(
        name="wlan0",
        media_type="wifi",
        status="UP",
        is_up=True,
        speed_mbps=150,
        mtu=1500,
        ipv4_addresses=["10.223.1.72"]
    )

    # First probe: 30ms
    evaluator.prober.execute_probe = MagicMock(return_value=ProbeSample(
        timestamp=1000.0, target="1.1.1.1", rtt_ms=30.0, success=True
    ))
    health1 = evaluator.evaluate_interface(snap)
    assert health1.jitter_ms is None

    # Second probe: 55ms -> jitter should be |55 - 30| = 25ms
    evaluator.prober.execute_probe = MagicMock(return_value=ProbeSample(
        timestamp=1001.0, target="1.1.1.1", rtt_ms=55.0, success=True
    ))
    health2 = evaluator.evaluate_interface(snap)
    assert health2.jitter_ms == pytest.approx(25.0, rel=1e-2)


def test_health_dict_serialization():
    health = InterfaceHealth(
        interface_name="wlan0",
        status=HealthStatus.GOOD,
        is_connected=True,
        latency_ms=25.456,
        jitter_ms=4.123,
        packet_loss_pct=0.0,
        upload_mbps=1.2345,
        download_mbps=10.5678,
        stability_score=98.5,
        reasons=["Latency is nominal."]
    )
    d = health.to_dict()
    assert d["interface_name"] == "wlan0"
    assert d["status"] == "GOOD"
    assert d["latency_ms"] == 25.46
    assert d["jitter_ms"] == 4.12
    assert d["upload_mbps"] == round(1.2345, 3)
    assert d["download_mbps"] == round(10.5678, 3)
    assert d["stability_score"] == 98.5
    assert len(d["reasons"]) == 1
