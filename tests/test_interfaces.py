"""
Unit tests for core.interfaces module
"""

import time
import pytest
from core.interfaces import (
    InterfaceMonitor,
    InterfaceSnapshot,
    BandwidthRate,
    format_bytes,
    format_speed
)


def test_format_bytes():
    assert format_bytes(500) == "500.00 B"
    assert format_bytes(1024) == "1.00 KB"
    assert format_bytes(1024 * 1024) == "1.00 MB"
    assert format_bytes(1024 * 1024 * 1024 * 2.5) == "2.50 GB"
    assert format_bytes(-10) == "0 B"


def test_format_speed():
    # 1 MB/s = 1,048,576 B/s = 8.39 Mbps
    speed_str = format_speed(1048576)
    assert "1.00 MB/s" in speed_str
    assert "8.39 Mbps" in speed_str
    assert format_speed(0) == "0.00 B/s (0.00 Mbps)"


def test_classify_media_type():
    assert InterfaceMonitor.classify_media_type("lo") == "loopback"
    assert InterfaceMonitor.classify_media_type("lo0") == "loopback"
    assert InterfaceMonitor.classify_media_type("eno1") == "ethernet"
    assert InterfaceMonitor.classify_media_type("eth0") == "ethernet"
    assert InterfaceMonitor.classify_media_type("enp3s0") == "ethernet"
    assert InterfaceMonitor.classify_media_type("wlan0") == "wifi"
    assert InterfaceMonitor.classify_media_type("wlp2s0") == "wifi"
    assert InterfaceMonitor.classify_media_type("docker0") == "virtual"
    assert InterfaceMonitor.classify_media_type("veth1234") == "virtual"
    assert InterfaceMonitor.classify_media_type("virbr0") == "virtual"
    assert InterfaceMonitor.classify_media_type("tailscale0") == "virtual"


def test_calculate_rate():
    monitor = InterfaceMonitor()
    t0 = 1000.0
    t1 = 1002.0  # 2 seconds elapsed

    prev = InterfaceSnapshot(
        name="test0",
        media_type="ethernet",
        status="UP",
        is_up=True,
        speed_mbps=1000,
        mtu=1500,
        bytes_sent=10_000_000,
        bytes_recv=20_000_000,
        packets_sent=1000,
        packets_recv=2000,
        timestamp=t0
    )

    curr = InterfaceSnapshot(
        name="test0",
        media_type="ethernet",
        status="UP",
        is_up=True,
        speed_mbps=1000,
        mtu=1500,
        bytes_sent=12_000_000,   # +2,000,000 bytes over 2s = 1,000,000 B/s
        bytes_recv=25_000_000,   # +5,000,000 bytes over 2s = 2,500,000 B/s
        packets_sent=1500,       # +500 pkts over 2s = 250 pps
        packets_recv=3000,       # +1000 pkts over 2s = 500 pps
        timestamp=t1
    )

    rate = monitor.calculate_rate(curr, prev)
    assert rate.bytes_sent_per_sec == pytest.approx(1_000_000.0, rel=1e-3)
    assert rate.bytes_recv_per_sec == pytest.approx(2_500_000.0, rel=1e-3)
    assert rate.packets_sent_per_sec == pytest.approx(250.0, rel=1e-3)
    assert rate.packets_recv_per_sec == pytest.approx(500.0, rel=1e-3)
    # 1,000,000 B/s * 8 / 1e6 = 8.0 Mbps
    assert rate.upload_mbps == pytest.approx(8.0, rel=1e-3)
    # 2,500,000 B/s * 8 / 1e6 = 20.0 Mbps
    assert rate.download_mbps == pytest.approx(20.0, rel=1e-3)


def test_calculate_rate_counter_reset():
    """Verify that counter reset/overflow does not produce negative rates."""
    monitor = InterfaceMonitor()
    prev = InterfaceSnapshot(
        name="test0", media_type="ethernet", status="UP", is_up=True,
        speed_mbps=1000, mtu=1500, bytes_sent=1000, bytes_recv=1000,
        packets_sent=10, packets_recv=10, timestamp=100.0
    )
    # Reset (bytes lower than previous)
    curr = InterfaceSnapshot(
        name="test0", media_type="ethernet", status="UP", is_up=True,
        speed_mbps=1000, mtu=1500, bytes_sent=200, bytes_recv=300,
        packets_sent=2, packets_recv=3, timestamp=101.0
    )

    rate = monitor.calculate_rate(curr, prev)
    assert rate.bytes_sent_per_sec == 0.0
    assert rate.bytes_recv_per_sec == 0.0
    assert rate.upload_mbps == 0.0


def test_interface_snapshot_to_dict():
    snap = InterfaceSnapshot(
        name="eth0",
        media_type="ethernet",
        status="UP",
        is_up=True,
        speed_mbps=1000,
        mtu=1500,
        mac_address="00:11:22:33:44:55",
        ipv4_addresses=["192.168.1.100"],
        default_gateway="192.168.1.1",
        has_default_gateway=True,
        bytes_sent=1000,
        bytes_recv=2000,
        rate=BandwidthRate(bytes_sent_per_sec=100, bytes_recv_per_sec=200, upload_mbps=0.0008, download_mbps=0.0016)
    )
    d = snap.to_dict()
    assert d["name"] == "eth0"
    assert d["media_type"] == "ethernet"
    assert d["status"] == "UP"
    assert d["is_up"] is True
    assert d["mac_address"] == "00:11:22:33:44:55"
    assert d["ipv4_addresses"] == ["192.168.1.100"]
    assert d["default_gateway"] == "192.168.1.1"
    assert d["rate"]["upload_mbps"] == 0.0008


def test_live_interface_enumeration():
    """Test interface enumeration against actual local environment."""
    monitor = InterfaceMonitor()
    interfaces = monitor.get_all_interfaces()

    assert len(interfaces) > 0
    assert "lo" in interfaces
    lo_snap = interfaces["lo"]
    assert lo_snap.media_type == "loopback"
    assert "127.0.0.1" in lo_snap.ipv4_addresses

    # Check local IPs
    local_ips = monitor.get_local_ip_addresses()
    assert "127.0.0.1" in local_ips


def test_compare_ethernet_and_wifi():
    """Verify comparison engine correctly classifies active link."""
    monitor = InterfaceMonitor()
    comparison = monitor.compare_ethernet_and_wifi()
    assert comparison is not None
    # On this machine, wlan0 is UP and eno1 is DOWN
    assert comparison.active_primary in ("wlan0", "eno1", None)
    assert len(comparison.notes) > 0
