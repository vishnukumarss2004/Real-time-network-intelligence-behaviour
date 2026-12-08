"""
Unit tests for core.flows and core.capture modules (Phase 2)
"""

import pytest
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR

from core.flows import (
    FlowTracker,
    PacketMetadata,
    NetworkFlow,
    PROTOCOL_ROLES,
    parse_tcp_flags,
    extract_tls_sni,
    canonical_flow_key
)
from core.capture import SyntheticTrafficGenerator, PacketCaptureController


def test_protocol_roles_coverage():
    """Verify all major protocols are documented with educational context."""
    expected_protocols = [
        "ETHERNET", "ARP", "IPv4", "IPv6", "TCP", "UDP",
        "DNS", "DHCP", "ICMP", "TLS/HTTPS", "HTTP"
    ]
    for proto in expected_protocols:
        assert proto in PROTOCOL_ROLES
        info = PROTOCOL_ROLES[proto]
        assert "name" in info
        assert "layer" in info
        assert "role" in info
        assert len(info["role"]) > 20


def test_parse_tcp_flags():
    assert parse_tcp_flags("S") == ["SYN"]
    assert parse_tcp_flags("SA") == ["SYN", "ACK"]
    assert parse_tcp_flags("FA") == ["FIN", "ACK"]
    assert parse_tcp_flags("RA") == ["RST", "ACK"]
    assert parse_tcp_flags("PA") == ["PSH", "ACK"]


def test_canonical_flow_key():
    # Forward
    key1, is_fwd1 = canonical_flow_key("10.0.0.1", 5000, "10.0.0.2", 80, "TCP")
    # Reverse
    key2, is_fwd2 = canonical_flow_key("10.0.0.2", 80, "10.0.0.1", 5000, "TCP")

    assert key1 == key2
    assert is_fwd1 != is_fwd2
    assert "TCP:" in key1


def test_extract_tls_sni_with_synthetic_payload():
    generator = SyntheticTrafficGenerator()
    test_domain = "api.github.com"
    payload = generator.create_tls_client_hello_payload(test_domain)

    extracted_sni = extract_tls_sni(payload)
    assert extracted_sni == test_domain

    # Verify invalid payload returns None safely
    assert extract_tls_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n") is None
    assert extract_tls_sni(b"\x16\x03\x01\x00\x05junk") is None


def test_dissect_arp_packet():
    tracker = FlowTracker(local_ips={"10.223.1.72"})
    arp_pkt = Ether() / ARP(op=1, psrc="10.223.1.72", pdst="10.223.1.199")

    meta = tracker.dissect_packet(arp_pkt, "wlan0")
    assert meta is not None
    assert meta.protocol == "ARP"
    assert meta.src_ip == "10.223.1.72"
    assert meta.dst_ip == "10.223.1.199"
    assert meta.is_local_src is True
    assert meta.is_local_dst is False
    assert "ARP who-has" in meta.summary_info


def test_dissect_dns_packet():
    tracker = FlowTracker()
    dns_pkt = Ether() / IP(src="10.0.0.5", dst="1.1.1.1") / UDP(sport=53210, dport=53) / DNS(rd=1, qd=DNSQR(qname="google.com"))

    meta = tracker.dissect_packet(dns_pkt, "wlan0")
    assert meta is not None
    assert meta.protocol == "DNS"
    assert meta.dns_query == "google.com"
    assert meta.src_port == 53210
    assert meta.dst_port == 53


def test_dissect_icmp_packet():
    tracker = FlowTracker()
    icmp_pkt = Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / ICMP(type=8)

    meta = tracker.dissect_packet(icmp_pkt, "wlan0")
    assert meta is not None
    assert meta.protocol == "ICMP"
    assert "Echo Request" in meta.summary_info


def test_flow_aggregation_and_state():
    tracker = FlowTracker()
    generator = SyntheticTrafficGenerator(local_ip="10.0.0.5")

    # Generate a web session (SYN -> SYN/ACK -> ACK -> TLS Client Hello -> Response -> FIN/ACK)
    pkts = generator.generate_web_session(domain="python.org", remote_ip="151.101.193.223")

    for pkt in pkts:
        tracker.process_packet(pkt, "wlan0")

    flows = tracker.get_active_flows()
    assert len(flows) >= 1

    flow = flows[0]
    assert flow.total_packets == len(pkts)
    assert flow.total_bytes > 0
    assert "SYN" in flow.tcp_flags_observed
    assert "ACK" in flow.tcp_flags_observed
    assert flow.tls_sni == "python.org"
    assert flow.state in ("CLOSED", "ESTABLISHED")


def test_protocol_distribution():
    tracker = FlowTracker()
    generator = SyntheticTrafficGenerator()

    # Ingest 2 DNS lookups and 1 ICMP ping
    for p in generator.generate_dns_lookup("example.org"):
        tracker.process_packet(p, "wlan0")
    for p in generator.generate_icmp_ping():
        tracker.process_packet(p, "wlan0")

    dist = tracker.get_protocol_distribution()
    assert dist["total_packets"] == 4
    assert "DNS" in dist["protocols"]
    assert "ICMP" in dist["protocols"]
    assert dist["protocols"]["DNS"]["packet_pct"] == 50.0
    assert dist["protocols"]["ICMP"]["packet_pct"] == 50.0


def test_synthetic_anomaly_generators():
    generator = SyntheticTrafficGenerator()

    # SYN scan generator
    syn_scan = generator.generate_syn_scan_anomaly(target_ip="10.0.0.99", port_count=20)
    assert len(syn_scan) == 20
    assert all(TCP in p and p[TCP].flags == "S" for p in syn_scan)

    # DNS flood generator
    dns_flood = generator.generate_dns_flood_anomaly(query_count=15)
    assert len(dns_flood) == 15
    assert all(DNS in p for p in dns_flood)

    # Watchlist generator
    watchlist_pkts = generator.generate_watchlist_ip_anomaly(watchlist_ip="198.51.100.14")
    assert len(watchlist_pkts) == 1
    assert watchlist_pkts[0][IP].dst == "198.51.100.14"


def test_capture_controller_simulation_mode():
    tracker = FlowTracker()
    controller = PacketCaptureController(tracker, interface="wlan0")

    controller.start_simulation(interval_sec=0.1)
    assert controller.mode == "SIMULATED"

    # Inject one-shot anomaly
    injected_count = controller.inject_synthetic_anomaly("syn_scan")
    assert injected_count == 25

    controller.stop()
    assert controller.mode == "STOPPED"
    assert len(tracker.get_active_flows()) > 0
