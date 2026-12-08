"""
RTNIS - Real-Time Network Intelligence System
Module: core/capture.py
Responsibility: Phase 2 - Packet Sniffing and Synthetic Traffic Generator

Features:
- Threaded live packet sniffer with Scapy AsyncSniffer
- Automatic permission detection and clear, actionable instructions
- High-fidelity Synthetic Traffic Generator for controlled testing without root
- Realistic simulated workflows: DNS resolution, TLS/HTTPS handshakes, ARP, ICMP, DHCP
- Controlled anomaly injection (SYN scans, DNS floods, threat-intel IP interaction)
"""

from __future__ import annotations

import sys
import time
import random
import threading
from typing import Optional, Callable, List, Dict, Any

import scapy.all as scapy_conf
scapy_conf.conf.verb = 0
from scapy.all import AsyncSniffer
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR
from scapy.packet import Packet

from .flows import FlowTracker, PacketMetadata


# =====================================================================
# Synthetic Traffic Generator
# =====================================================================

class SyntheticTrafficGenerator:
    """
    Generates realistic network packets to safely test RTNIS modules,
    flow aggregation, and anomaly detection rules without root privileges.
    """

    DOMAINS = [
        "google.com", "github.com", "cloudflare.com", "wikipedia.org",
        "python.org", "kernel.org", "archlinux.org", "api.github.com"
    ]

    WEB_IPS = [
        "142.250.190.46", "140.82.121.3", "104.16.132.229", "198.35.26.96",
        "151.101.193.223", "199.232.192.133"
    ]

    def __init__(self, local_ip: str = "10.223.1.72", gateway_ip: str = "10.223.1.199", interface: str = "wlan0"):
        self.local_ip = local_ip
        self.gateway_ip = gateway_ip
        self.interface = interface
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def create_tls_client_hello_payload(self, server_name: str) -> bytes:
        """Construct a minimal, valid TLS 1.2/1.3 Client Hello byte sequence containing SNI."""
        sni_bytes = server_name.encode('utf-8')
        # Server Name Indication extension data:
        # 0x0000 (ext type) + 2 bytes total len + 2 bytes list len + 0x00 (host_name) + 2 bytes name len + sni
        ext_sni_data = (
            b"\x00\x00" +  # ext type: server_name
            (len(sni_bytes) + 5).to_bytes(2, 'big') +
            (len(sni_bytes) + 3).to_bytes(2, 'big') +
            b"\x00" +
            len(sni_bytes).to_bytes(2, 'big') +
            sni_bytes
        )
        extensions = ext_sni_data
        ext_len = len(extensions).to_bytes(2, 'big')

        # Handshake body:
        # client_version(2B: 0x0303) + random(32B) + session_id(1B len: 0) + cipher_suites(2B len + suites) + compression(1B len: 0) + extensions
        client_random = b"\x01" * 32
        cipher_suites = b"\x00\x04\x13\x01\xc0\x2f"
        compression = b"\x01\x00"
        handshake_body = (
            b"\x03\x03" + client_random + b"\x00" + cipher_suites + compression + ext_len + extensions
        )

        # Handshake Header: 0x01 (Client Hello) + 3 bytes length
        handshake_msg = b"\x01" + len(handshake_body).to_bytes(3, 'big') + handshake_body

        # TLS Record Header: 0x16 (Handshake) + 0x0301 (TLS 1.0 record format) + 2 bytes length
        record = b"\x16\x03\x01" + len(handshake_msg).to_bytes(2, 'big') + handshake_msg
        return record

    DEFAULT_SRC_MAC = "94:bb:43:41:34:41"
    DEFAULT_DST_MAC = "cc:2d:e0:11:22:33"

    def generate_dns_lookup(self, domain: Optional[str] = None) -> List[Packet]:
        """Simulate DNS query to 1.1.1.1 and answer."""
        qdomain = domain or random.choice(self.DOMAINS)
        sport = random.randint(40000, 65000)

        # 1. Query from client to resolver
        req = (
            Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) /
            IP(src=self.local_ip, dst="1.1.1.1") /
            UDP(sport=sport, dport=53) /
            DNS(rd=1, qd=DNSQR(qname=qdomain))
        )
        # 2. Response from resolver to client
        resp = (
            Ether(src=self.DEFAULT_DST_MAC, dst=self.DEFAULT_SRC_MAC) /
            IP(src="1.1.1.1", dst=self.local_ip) /
            UDP(sport=53, dport=sport) /
            DNS(qr=1, rd=1, ra=1, qd=DNSQR(qname=qdomain))
        )
        return [req, resp]

    def generate_web_session(self, domain: Optional[str] = None, remote_ip: Optional[str] = None) -> List[Packet]:
        """Simulate a complete TLS HTTPS session (Handshake + Client Hello + Teardown)."""
        dst_domain = domain or random.choice(self.DOMAINS)
        dst_ip = remote_ip or random.choice(self.WEB_IPS)
        sport = random.randint(35000, 60000)

        # 1. TCP 3-Way Handshake
        syn = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=dst_ip) / TCP(sport=sport, dport=443, flags="S", seq=1000)
        syn_ack = Ether(src=self.DEFAULT_DST_MAC, dst=self.DEFAULT_SRC_MAC) / IP(src=dst_ip, dst=self.local_ip) / TCP(sport=443, dport=sport, flags="SA", seq=5000, ack=1001)
        ack = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=dst_ip) / TCP(sport=sport, dport=443, flags="A", seq=1001, ack=5001)

        # 2. TLS Client Hello with SNI
        tls_payload = self.create_tls_client_hello_payload(dst_domain)
        client_hello = (
            Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=dst_ip) /
            TCP(sport=sport, dport=443, flags="PA", seq=1001, ack=5001) /
            tls_payload
        )

        # 3. Server Response
        server_resp = (
            Ether(src=self.DEFAULT_DST_MAC, dst=self.DEFAULT_SRC_MAC) / IP(src=dst_ip, dst=self.local_ip) /
            TCP(sport=443, dport=sport, flags="PA", seq=5001, ack=1001 + len(tls_payload))
        )

        # 4. Connection teardown (FIN-ACK)
        fin = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=dst_ip) / TCP(sport=sport, dport=443, flags="FA", seq=1001 + len(tls_payload), ack=5050)
        fin_ack = Ether(src=self.DEFAULT_DST_MAC, dst=self.DEFAULT_SRC_MAC) / IP(src=dst_ip, dst=self.local_ip) / TCP(sport=443, dport=sport, flags="FA", seq=5050, ack=1002 + len(tls_payload))

        return [syn, syn_ack, ack, client_hello, server_resp, fin, fin_ack]

    def generate_arp_traffic(self) -> List[Packet]:
        """Simulate local ARP address resolution."""
        who_has = Ether(src=self.DEFAULT_SRC_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1,
            hwsrc="94:bb:43:41:34:41",
            psrc=self.local_ip,
            hwdst="00:00:00:00:00:00",
            pdst=self.gateway_ip
        )
        is_at = Ether(src=self.DEFAULT_DST_MAC, dst=self.DEFAULT_SRC_MAC) / ARP(
            op=2,
            hwsrc="cc:2d:e0:11:22:33",
            psrc=self.gateway_ip,
            hwdst="94:bb:43:41:34:41",
            pdst=self.local_ip
        )
        return [who_has, is_at]

    def generate_icmp_ping(self) -> List[Packet]:
        """Simulate ICMP Echo Request and Reply (Ping)."""
        target = "1.1.1.1"
        req = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=target) / ICMP(type=8, id=1234, seq=1)
        resp = Ether(src=self.DEFAULT_DST_MAC, dst=self.DEFAULT_SRC_MAC) / IP(src=target, dst=self.local_ip) / ICMP(type=0, id=1234, seq=1)
        return [req, resp]

    def generate_syn_scan_anomaly(self, target_ip: str = "10.223.1.200", port_count: int = 25) -> List[Packet]:
        """Simulate a rapid TCP SYN port scan (Security Anomaly)."""
        packets = []
        sport = 49152
        ports = random.sample(range(20, 1024), port_count)
        for dport in ports:
            p = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=target_ip) / TCP(sport=sport, dport=dport, flags="S", seq=random.randint(100, 100000))
            packets.append(p)
        return packets

    def generate_dns_flood_anomaly(self, query_count: int = 30) -> List[Packet]:
        """Simulate an abnormal burst of DNS queries (Security Anomaly)."""
        packets = []
        for i in range(query_count):
            random_host = f"sub{i}-{random.randint(1000, 9999)}.anomalous-dns.net"
            sport = random.randint(40000, 65000)
            p = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst="1.1.1.1") / UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname=random_host))
            packets.append(p)
        return packets

    def generate_watchlist_ip_anomaly(self, watchlist_ip: str = "198.51.100.14") -> List[Packet]:
        """Simulate connection to a threat intelligence watchlist IP."""
        sport = 55123
        syn = Ether(src=self.DEFAULT_SRC_MAC, dst=self.DEFAULT_DST_MAC) / IP(src=self.local_ip, dst=watchlist_ip) / TCP(sport=sport, dport=4444, flags="S", seq=999)
        return [syn]

    def start_background_simulation(self, packet_callback: Callable[[Packet, str], None], interval_sec: float = 0.5):
        """Run continuous simulated packet feed in a background daemon thread."""
        if self._running:
            return

        self._running = True

        def _worker():
            generators = [
                self.generate_web_session,
                self.generate_dns_lookup,
                self.generate_arp_traffic,
                self.generate_icmp_ping
            ]
            while self._running:
                gen = random.choice(generators)
                try:
                    pkts = gen()
                    for pkt in pkts:
                        packet_callback(pkt, self.interface)
                except Exception:
                    pass
                time.sleep(interval_sec)

        self._thread = threading.Thread(target=_worker, name="SyntheticTrafficGen", daemon=True)
        self._thread.start()

    def stop_background_simulation(self):
        """Stop background simulation."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)


# =====================================================================
# Packet Capture Controller
# =====================================================================

class PacketCaptureController:
    """
    Manages packet ingestion from either live Scapy sniffing or
    the SyntheticTrafficGenerator, feeding all events into the FlowTracker.
    """

    def __init__(self, flow_tracker: FlowTracker, interface: Optional[str] = "wlan0"):
        self.flow_tracker = flow_tracker
        self.interface = interface
        self._sniffer: Optional[AsyncSniffer] = None
        self._synth_generator = SyntheticTrafficGenerator(interface=interface or "wlan0")
        self._mode = "STOPPED"  # 'LIVE', 'SIMULATED', 'STOPPED'
        self._error_message: Optional[str] = None

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def error_message(self) -> Optional[str]:
        return self._error_message

    def start_live(self, iface: Optional[str] = None) -> bool:
        """
        Attempt to start live packet sniffing on the designated interface.
        Returns True if successful, or False if permission is denied.
        """
        target_iface = iface or self.interface
        self._error_message = None

        # 1. Test socket permission synchronously to avoid background thread crashes
        try:
            import socket
            test_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            test_sock.close()
        except (PermissionError, OSError) as e:
            self._error_message = (
                f"Permission denied while attempting raw packet capture on physical interface '{target_iface}': {e}.\n"
                f"Linux requires raw socket permissions to capture real network packets from Ethernet/Wi-Fi.\n\n"
                f"To connect to your real network, run with sudo:\n"
                f"    sudo {sys.executable} ...\n\n"
                f"Or grant permanent network packet capabilities to Python (one-time command):\n"
                f"    sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f {sys.executable})\n"
            )
            self._sniffer = None
            self._mode = "STOPPED"
            return False

        # 2. Start Scapy AsyncSniffer on physical interface
        try:
            def _packet_handler(pkt):
                self.flow_tracker.process_packet(pkt, target_iface or "default")

            self._sniffer = AsyncSniffer(
                iface=target_iface,
                prn=_packet_handler,
                store=False,
                filter="ip or arp"
            )
            self._sniffer.start()
            self._mode = "LIVE"
            return True

        except (PermissionError, Exception) as e:
            err_str = str(e)
            self._error_message = (
                f"Permission denied while attempting raw packet capture on '{target_iface}': {err_str}.\n"
                f"To enable live sniffing, run with sudo:\n"
                f"    sudo /home/netkiddo01/.gemini/antigravity/scratch/rtnis/venv/bin/python ...\n"
                f"Or grant packet capabilities to python:\n"
                f"    sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))"
            )
            self._sniffer = None
            self._mode = "STOPPED"
            return False

    def start_simulation(self, interval_sec: float = 0.5):
        """Start synthetic traffic feed without requiring root permissions."""
        self.stop()
        self._synth_generator.start_background_simulation(
            packet_callback=self.flow_tracker.process_packet,
            interval_sec=interval_sec
        )
        self._mode = "SIMULATED"

    def inject_synthetic_anomaly(self, anomaly_type: str = "syn_scan") -> int:
        """Inject a one-shot anomaly batch for test verification."""
        if anomaly_type == "syn_scan":
            pkts = self._synth_generator.generate_syn_scan_anomaly()
        elif anomaly_type == "dns_flood":
            pkts = self._synth_generator.generate_dns_flood_anomaly()
        elif anomaly_type == "watchlist":
            pkts = self._synth_generator.generate_watchlist_ip_anomaly()
        else:
            pkts = []

        for p in pkts:
            self.flow_tracker.process_packet(p, self.interface or "wlan0")
        return len(pkts)

    def stop(self):
        """Gracefully stop any active capture or simulation."""
        if self._mode == "LIVE" and self._sniffer:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        elif self._mode == "SIMULATED":
            self._synth_generator.stop_background_simulation()

        self._mode = "STOPPED"
