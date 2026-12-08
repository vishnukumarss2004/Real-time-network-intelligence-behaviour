"""
Unit tests for core.detector module (Phase 4)
"""

import time
import pytest
from core.flows import PacketMetadata
from core.detector import AlertSeverity, SecurityAlert, AnomalyDetector
from config import NetworkConfig


@pytest.fixture
def detector():
    cfg = NetworkConfig(
        syn_scan_threshold=15,
        connection_spike_threshold=20,
        watchlist_ips=["198.51.100.14"]
    )
    return AnomalyDetector(config=cfg, cooldown_sec=2.0)


def test_watchlist_match_high_alert(detector):
    meta = PacketMetadata(
        timestamp=time.time(),
        interface="wlan0",
        length=60,
        protocol="TCP",
        src_ip="10.223.1.72",
        dst_ip="198.51.100.14",
        src_port=49152,
        dst_port=443,
        tcp_flags=["SYN"]
    )
    alerts = detector.inspect_packet(meta)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.severity == AlertSeverity.HIGH
    assert a.rule_name == "THREAT_INTEL_WATCHLIST_MATCH"
    assert "Watchlist Match" in a.reason
    assert "198.51.100.14" in a.evidence
    assert len(a.recommended_action) > 10


def test_tcp_syn_port_scan_high_alert(detector):
    alerts_triggered = []
    t = time.time()
    # Send 15 SYN packets to 15 distinct ports on target host
    for port in range(100, 116):
        meta = PacketMetadata(
            timestamp=t + (port - 100) * 0.05,
            interface="wlan0",
            length=60,
            protocol="TCP",
            src_ip="10.223.1.72",
            dst_ip="10.223.1.200",
            src_port=54321,
            dst_port=port,
            tcp_flags=["SYN"]
        )
        alerts = detector.inspect_packet(meta)
        alerts_triggered.extend(alerts)

    assert len(alerts_triggered) >= 1
    scan_alert = next((a for a in alerts_triggered if a.rule_name == "TCP_SYN_PORT_SCAN"), None)
    assert scan_alert is not None
    assert scan_alert.severity == AlertSeverity.HIGH
    assert "Possible TCP SYN port scan" in scan_alert.reason
    assert "10.223.1.200" in scan_alert.evidence


def test_arp_spoofing_high_alert(detector):
    t = time.time()
    # 1. Normal ARP mapping
    meta1 = PacketMetadata(
        timestamp=t,
        interface="wlan0",
        length=42,
        protocol="ARP",
        src_ip="10.223.1.199",
        src_mac="cc:2d:e0:11:22:33"
    )
    detector.inspect_packet(meta1)

    # 2. Conflicting MAC claiming the same gateway IP
    meta2 = PacketMetadata(
        timestamp=t + 0.1,
        interface="wlan0",
        length=42,
        protocol="ARP",
        src_ip="10.223.1.199",
        src_mac="de:ad:be:ef:00:01"
    )
    alerts = detector.inspect_packet(meta2)
    assert len(alerts) == 1
    arp_alert = alerts[0]
    assert arp_alert.severity == AlertSeverity.HIGH
    assert arp_alert.rule_name == "ARP_SPOOFING_OR_CONFLICT"
    assert "cc:2d:e0:11:22:33" in arp_alert.evidence
    assert "de:ad:be:ef:00:01" in arp_alert.evidence


def test_connection_spike_medium_alert(detector):
    alerts_triggered = []
    t = time.time()
    # Generate 25 rapid distinct connection attempts
    for i in range(25):
        meta = PacketMetadata(
            timestamp=t + i * 0.02,
            interface="wlan0",
            length=60,
            protocol="TCP",
            src_ip="10.223.1.72",
            dst_ip=f"10.0.0.{i+1}",
            src_port=40000 + i,
            dst_port=80,
            tcp_flags=["SYN"]
        )
        alerts = detector.inspect_packet(meta)
        alerts_triggered.extend(alerts)

    spike_alert = next((a for a in alerts_triggered if a.rule_name == "UNUSUAL_CONNECTION_SPIKE"), None)
    assert spike_alert is not None
    assert spike_alert.severity == AlertSeverity.MEDIUM
    assert "Unusual connection spike" in spike_alert.reason


def test_suspicious_port_medium_alert(detector):
    meta = PacketMetadata(
        timestamp=time.time(),
        interface="wlan0",
        length=60,
        protocol="TCP",
        src_ip="10.223.1.72",
        dst_ip="192.168.1.50",
        src_port=51234,
        dst_port=4444,  # Metasploit default listener port
        tcp_flags=["SYN"]
    )
    alerts = detector.inspect_packet(meta)
    assert len(alerts) == 1
    port_alert = alerts[0]
    assert port_alert.severity == AlertSeverity.MEDIUM
    assert port_alert.rule_name == "SUSPICIOUS_PORT_ACCESS"
    assert "4444" in port_alert.evidence


def test_dns_rate_spike_low_alert(detector):
    alerts_triggered = []
    t = time.time()
    # 26 queries in 1 second
    for i in range(26):
        meta = PacketMetadata(
            timestamp=t + i * 0.03,
            interface="wlan0",
            length=70,
            protocol="DNS",
            src_ip="10.223.1.72",
            dst_ip="1.1.1.1",
            src_port=50000 + i,
            dst_port=53,
            dns_query=f"probe-{i}.test.net"
        )
        alerts = detector.inspect_packet(meta)
        alerts_triggered.extend(alerts)

    dns_alert = next((a for a in alerts_triggered if a.rule_name == "ABNORMAL_DNS_RATE_SPIKE"), None)
    assert dns_alert is not None
    assert dns_alert.severity == AlertSeverity.LOW
    assert "Unusual increase in DNS requests" in dns_alert.reason


def test_legacy_protocol_low_alert(detector):
    meta = PacketMetadata(
        timestamp=time.time(),
        interface="wlan0",
        length=60,
        protocol="TCP",
        src_ip="10.223.1.72",
        dst_ip="10.0.0.1",
        src_port=45000,
        dst_port=23,  # Telnet
        tcp_flags=["SYN"]
    )
    alerts = detector.inspect_packet(meta)
    assert len(alerts) == 1
    telnet_alert = alerts[0]
    assert telnet_alert.severity == AlertSeverity.LOW
    assert telnet_alert.rule_name == "LEGACY_PLAINTEXT_PROTOCOL"
    assert "Telnet" in telnet_alert.reason


def test_alert_deduplication_cooldown(detector):
    t = time.time()
    meta = PacketMetadata(
        timestamp=t,
        interface="wlan0",
        length=60,
        protocol="TCP",
        src_ip="10.223.1.72",
        dst_ip="198.51.100.14",
        dst_port=443,
        tcp_flags=["SYN"]
    )
    # First packet triggers alert
    alerts1 = detector.inspect_packet(meta)
    assert len(alerts1) == 1

    # Second identical packet immediately after should be suppressed by cooldown
    meta.timestamp = t + 0.5
    alerts2 = detector.inspect_packet(meta)
    assert len(alerts2) == 0

    # Third packet after cooldown expires (cooldown=2.0s) triggers new alert
    meta.timestamp = t + 2.5
    alerts3 = detector.inspect_packet(meta)
    assert len(alerts3) == 1


def test_severity_counts_and_acknowledgment(detector):
    t = time.time()
    # Trigger HIGH alert
    detector.inspect_packet(PacketMetadata(
        timestamp=t, interface="wlan0", length=60, protocol="TCP",
        dst_ip="198.51.100.14", dst_port=443
    ))
    # Trigger MEDIUM alert
    detector.inspect_packet(PacketMetadata(
        timestamp=t, interface="wlan0", length=60, protocol="TCP",
        dst_ip="10.0.0.2", dst_port=1337
    ))
    # Trigger LOW alert
    detector.inspect_packet(PacketMetadata(
        timestamp=t, interface="wlan0", length=60, protocol="TCP",
        dst_ip="10.0.0.3", dst_port=21
    ))

    counts = detector.get_severity_counts()
    assert counts["HIGH"] == 1
    assert counts["MEDIUM"] == 1
    assert counts["LOW"] == 1
    assert counts["TOTAL"] == 3

    recent = detector.get_recent_alerts()
    assert len(recent) == 3
    first_alert = recent[0]
    assert first_alert.acknowledged is False

    # Acknowledge
    ok = detector.acknowledge_alert(first_alert.alert_id)
    assert ok is True
    assert first_alert.acknowledged is True
