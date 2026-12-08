"""
RTNIS - Real-Time Network Intelligence System
Module: core/flows.py
Responsibility: Phase 2 - Protocol Identification, Packet Dissection, and Flow Aggregation

Features:
- Protocol dissection: Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, DHCP, TLS/HTTPS, HTTP
- TCP flag parsing: SYN, ACK, FIN, RST, PSH, URG
- Safe TLS Server Name Indication (SNI) extraction without payload decryption
- 5-tuple canonical bidirectional flow aggregation
- Flow state tracking: SYN_SENT, ESTABLISHED, CLOSED, RESET, UDP_ACTIVE
- Thread-safe flow table with activity timeouts and protocol distribution metrics
- Protocol Encyclopedia explaining the role of each protocol in the network
"""

from __future__ import annotations

import time
import socket
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from threading import Lock

# Scapy imports
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.dhcp import DHCP, BOOTP


# =====================================================================
# Protocol Encyclopedia & Educational Context
# =====================================================================

PROTOCOL_ROLES: Dict[str, Dict[str, str]] = {
    "ETHERNET": {
        "name": "Ethernet II (IEEE 802.3)",
        "layer": "Data Link (Layer 2)",
        "role": "Frames and transports packets between physical Network Interface Cards (NICs) on the same local broadcast domain using 48-bit MAC addresses."
    },
    "ARP": {
        "name": "Address Resolution Protocol",
        "layer": "Data Link / Network (Layer 2/3)",
        "role": "Resolves known IPv4 network addresses to local physical MAC addresses. Essential for local communication; vulnerable to ARP spoofing/poisoning without inspection."
    },
    "IPv4": {
        "name": "Internet Protocol version 4",
        "layer": "Network (Layer 3)",
        "role": "Core routing protocol delivering datagrams across interconnected networks using 32-bit addresses, handling packet fragmentation, TTL, and routing."
    },
    "IPv6": {
        "name": "Internet Protocol version 6",
        "layer": "Network (Layer 3)",
        "role": "Modern successor to IPv4 with a 128-bit address space, integrated IPsec capabilities, no network-layer fragmentation by routers, and stateless autoconfiguration."
    },
    "TCP": {
        "name": "Transmission Control Protocol",
        "layer": "Transport (Layer 4)",
        "role": "Reliable, connection-oriented, full-duplex byte stream service using a 3-way handshake (SYN, SYN-ACK, ACK), sequence numbers, acknowledgments, and flow control."
    },
    "UDP": {
        "name": "User Datagram Protocol",
        "layer": "Transport (Layer 4)",
        "role": "Lightweight, connectionless transport offering minimal latency without guaranteed delivery, retransmission, or handshake overhead. Used for DNS, VoIP, and video."
    },
    "DNS": {
        "name": "Domain Name System",
        "layer": "Application (Layer 7)",
        "role": "Translates human-friendly domain names (e.g. google.com) into numeric IP addresses, operating over UDP/TCP port 53. Monitored for tunneling and domain generation algorithms."
    },
    "DHCP": {
        "name": "Dynamic Host Configuration Protocol",
        "layer": "Application (Layer 7)",
        "role": "Automates IP address assignment, default gateway dissemination, and DNS server discovery for devices joining the network using DORA (Discover, Offer, Request, Acknowledge)."
    },
    "ICMP": {
        "name": "Internet Control Message Protocol",
        "layer": "Network Management (Layer 3)",
        "role": "Carries error messages and operational information such as destination unreachable, TTL expired, and echo request/reply (ping) for connectivity and latency measurement."
    },
    "TLS/HTTPS": {
        "name": "Transport Layer Security / HTTPS",
        "layer": "Presentation / Security (Layer 6)",
        "role": "Cryptographically protects transport payloads with TLS encryption. RTNIS observes only unencrypted handshake headers (such as Server Name Indication) and never decrypts payloads."
    },
    "HTTP": {
        "name": "Hypertext Transfer Protocol",
        "layer": "Application (Layer 7)",
        "role": "Foundation of data communication on the World Wide Web, transporting hypertext documents and RESTful API data in plaintext over TCP."
    },
    "OTHER": {
        "name": "Miscellaneous / Encapsulated Protocol",
        "layer": "Various",
        "role": "Unclassified or proprietary network protocols observed in transit."
    }
}


# =====================================================================
# Packet and Flow Data Structures
# =====================================================================

@dataclass
class PacketMetadata:
    """Detailed metadata dissected from an individual network packet."""
    timestamp: float
    interface: str
    length: int
    eth_type: str = "Ethernet"
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = "OTHER"
    tcp_flags: List[str] = field(default_factory=list)
    dns_query: Optional[str] = None
    tls_sni: Optional[str] = None
    dhcp_type: Optional[str] = None
    summary_info: str = ""
    is_local_src: bool = False
    is_local_dst: bool = False
    is_suspicious: bool = False
    suspicious_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "interface": self.interface,
            "length": self.length,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "tcp_flags": self.tcp_flags,
            "summary_info": self.summary_info,
            "dns_query": self.dns_query,
            "tls_sni": self.tls_sni,
            "is_local_src": self.is_local_src,
            "is_local_dst": self.is_local_dst,
            "is_suspicious": self.is_suspicious,
            "suspicious_reason": self.suspicious_reason,
        }


@dataclass
class NetworkFlow:
    """Summarized bidirectional traffic flow tracked by 5-tuple."""
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    interface: str
    first_seen: float
    last_seen: float
    packets_forward: int = 0
    packets_reverse: int = 0
    bytes_forward: int = 0
    bytes_reverse: int = 0
    tcp_flags_observed: Set[str] = field(default_factory=set)
    state: str = "ACTIVE"
    dns_query: Optional[str] = None
    tls_sni: Optional[str] = None
    is_suspicious: bool = False
    suspicious_reason: Optional[str] = None

    @property
    def total_packets(self) -> int:
        return self.packets_forward + self.packets_reverse

    @property
    def total_bytes(self) -> int:
        return self.bytes_forward + self.bytes_reverse

    @property
    def duration_sec(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "interface": self.interface,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_sec": round(self.duration_sec, 2),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "bytes_forward": self.bytes_forward,
            "bytes_reverse": self.bytes_reverse,
            "state": self.state,
            "tcp_flags": sorted(list(self.tcp_flags_observed)),
            "dns_query": self.dns_query,
            "tls_sni": self.tls_sni,
            "is_suspicious": self.is_suspicious,
            "suspicious_reason": self.suspicious_reason,
        }


# =====================================================================
# Protocol Dissection Helpers
# =====================================================================

def parse_tcp_flags(flags_val: Any) -> List[str]:
    """Extract list of active TCP flag names (SYN, ACK, FIN, RST, PSH, URG)."""
    flags_list: List[str] = []
    # Scapy flags can be a FlagValue object or an int or string
    flags_str = str(flags_val).upper()
    flag_map = {
        'F': 'FIN',
        'S': 'SYN',
        'R': 'RST',
        'P': 'PSH',
        'A': 'ACK',
        'U': 'URG',
        'E': 'ECE',
        'C': 'CWR'
    }
    for char, name in flag_map.items():
        if char in flags_str:
            flags_list.append(name)
    return flags_list


def extract_tls_sni(payload: bytes) -> Optional[str]:
    """
    Safely extract Server Name Indication (SNI) hostname from TLS Client Hello.
    Does NOT decrypt or inspect encrypted payloads.
    """
    if len(payload) < 43:
        return None
    # 0x16 = Handshake record
    if payload[0] != 0x16:
        return None
    # Handshake type 0x01 = Client Hello
    if payload[5] != 0x01:
        return None

    try:
        offset = 43
        session_id_len = payload[offset]
        offset += 1 + session_id_len

        # Cipher Suites
        cipher_suites_len = int.from_bytes(payload[offset:offset+2], 'big')
        offset += 2 + cipher_suites_len

        # Compression methods
        comp_len = payload[offset]
        offset += 1 + comp_len

        # Extensions
        if offset + 2 > len(payload):
            return None
        ext_total_len = int.from_bytes(payload[offset:offset+2], 'big')
        offset += 2
        end_offset = offset + ext_total_len

        while offset + 4 <= end_offset and offset + 4 <= len(payload):
            ext_type = int.from_bytes(payload[offset:offset+2], 'big')
            ext_len = int.from_bytes(payload[offset+2:offset+4], 'big')
            offset += 4
            if ext_type == 0:  # server_name extension
                if offset + 5 <= len(payload):
                    # server_name_list length (2B), type (1B, 0=hostname), name_length (2B)
                    name_len = int.from_bytes(payload[offset+3:offset+5], 'big')
                    sni_bytes = payload[offset+5:offset+5+name_len]
                    return sni_bytes.decode('utf-8', errors='ignore')
            offset += ext_len
    except Exception:
        return None

    return None


def canonical_flow_key(
    src_ip: str,
    src_port: Optional[int],
    dst_ip: str,
    dst_port: Optional[int],
    protocol: str
) -> Tuple[str, bool]:
    """
    Generate a canonical bidirectional flow ID.
    Returns (flow_id, is_forward_direction).
    """
    ep1 = f"{src_ip}:{src_port or 0}"
    ep2 = f"{dst_ip}:{dst_port or 0}"

    if ep1 <= ep2:
        return f"{protocol}:{ep1}<->{ep2}", True
    else:
        return f"{protocol}:{ep2}<->{ep1}", False


# =====================================================================
# Flow Tracker Engine
# =====================================================================

class FlowTracker:
    """
    Thread-safe tracker that aggregates packet metadata into network flows,
    tracks protocol distributions, and manages flow lifecycles.
    """

    def __init__(self, flow_timeout_sec: float = 120.0, local_ips: Optional[Set[str]] = None):
        self.flow_timeout_sec = flow_timeout_sec
        self.local_ips: Set[str] = local_ips or {"127.0.0.1", "::1"}
        self._flows: Dict[str, NetworkFlow] = {}
        self._protocol_counts: Dict[str, int] = {}
        self._protocol_bytes: Dict[str, int] = {}
        self._total_packets: int = 0
        self._total_bytes: int = 0
        self._recent_packets: List[PacketMetadata] = []
        self._lock = Lock()

    def update_local_ips(self, ips: Set[str]):
        """Update known local host IP addresses."""
        with self._lock:
            self.local_ips = set(ips)

    def dissect_packet(self, packet: Any, interface: str) -> Optional[PacketMetadata]:
        """
        Dissect a Scapy packet into a standardized PacketMetadata object.
        Preserves metadata while discarding raw payload bytes.
        """
        ts = float(getattr(packet, 'time', time.time()))
        pkt_len = len(packet)

        meta = PacketMetadata(
            timestamp=ts,
            interface=interface,
            length=pkt_len
        )

        # 1. Layer 2: Ethernet / MAC
        if Ether in packet:
            meta.src_mac = packet[Ether].src
            meta.dst_mac = packet[Ether].dst

        # 2. Layer 2/3: ARP
        if ARP in packet:
            arp = packet[ARP]
            meta.protocol = "ARP"
            meta.eth_type = "ARP"
            meta.src_ip = arp.psrc
            meta.dst_ip = arp.pdst
            meta.src_mac = arp.hwsrc
            meta.dst_mac = arp.hwdst
            op_name = "who-has" if arp.op == 1 else ("is-at" if arp.op == 2 else f"op={arp.op}")
            meta.summary_info = f"ARP {op_name} {arp.pdst} tell {arp.psrc}"
            return self._finalize_packet_meta(meta)

        # 3. Layer 3: IPv4
        if IP in packet:
            ip = packet[IP]
            meta.eth_type = "IPv4"
            meta.src_ip = ip.src
            meta.dst_ip = ip.dst
            proto_num = ip.proto
        elif IPv6 in packet:
            ip6 = packet[IPv6]
            meta.eth_type = "IPv6"
            meta.src_ip = ip6.src
            meta.dst_ip = ip6.dst
            proto_num = ip6.nh
        else:
            meta.protocol = "ETHERNET"
            meta.summary_info = f"Ethernet frame {meta.src_mac} -> {meta.dst_mac}"
            return self._finalize_packet_meta(meta)

        # 4. Layer 4 & Application
        if TCP in packet:
            tcp = packet[TCP]
            meta.protocol = "TCP"
            meta.src_port = tcp.sport
            meta.dst_port = tcp.dport
            meta.tcp_flags = parse_tcp_flags(tcp.flags)

            # Check for TLS Handshake SNI
            if tcp.dport == 443 or tcp.sport == 443 or b"\x16\x03" in bytes(tcp.payload)[:3]:
                meta.protocol = "TLS/HTTPS"
                sni = extract_tls_sni(bytes(tcp.payload))
                if sni:
                    meta.tls_sni = sni
                    meta.summary_info = f"TLS SNI: {sni}"
                else:
                    meta.summary_info = f"TLS [{','.join(meta.tcp_flags)}]"
            elif tcp.dport in (80, 8080, 8000) or tcp.sport in (80, 8080, 8000):
                meta.protocol = "HTTP"
                meta.summary_info = f"HTTP [{','.join(meta.tcp_flags)}]"
            else:
                meta.summary_info = f"TCP {meta.src_port} -> {meta.dst_port} [{','.join(meta.tcp_flags)}]"

        elif UDP in packet:
            udp = packet[UDP]
            meta.protocol = "UDP"
            meta.src_port = udp.sport
            meta.dst_port = udp.dport

            # DNS inspection
            if DNS in packet:
                meta.protocol = "DNS"
                dns = packet[DNS]
                qname = None
                if dns.qd:
                    qd_obj = dns.qd[0] if (isinstance(dns.qd, list) or hasattr(dns.qd, '__getitem__')) else dns.qd
                    raw_qname = getattr(qd_obj, 'qname', None) or getattr(dns.qd, 'qname', None)
                    if isinstance(raw_qname, bytes):
                        qname = raw_qname.decode('utf-8', errors='ignore')
                    elif raw_qname:
                        qname = str(raw_qname)
                    if qname:
                        qname = qname.rstrip('.')

                if qname:
                    meta.dns_query = qname
                    qr_type = "Query" if dns.qr == 0 else "Response"
                    meta.summary_info = f"DNS {qr_type} for '{qname}'"
                else:
                    meta.summary_info = "DNS Message"
            # DHCP inspection
            elif DHCP in packet or BOOTP in packet or meta.src_port in (67, 68) or meta.dst_port in (67, 68):
                meta.protocol = "DHCP"
                meta.summary_info = "DHCP Request/Response"
            else:
                meta.summary_info = f"UDP {meta.src_port} -> {meta.dst_port}"

        elif ICMP in packet:
            meta.protocol = "ICMP"
            icmp = packet[ICMP]
            type_name = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable", 11: "Time Exceeded"}.get(icmp.type, f"Type {icmp.type}")
            meta.summary_info = f"ICMP {type_name}"

        return self._finalize_packet_meta(meta)

    def _finalize_packet_meta(self, meta: PacketMetadata) -> PacketMetadata:
        """Tag locality and finalize packet metadata."""
        if meta.src_ip:
            meta.is_local_src = meta.src_ip in self.local_ips
        if meta.dst_ip:
            meta.is_local_dst = meta.dst_ip in self.local_ips
        return meta

    def process_packet(self, packet: Any, interface: str) -> Optional[PacketMetadata]:
        """
        Dissect packet and update flow tables and statistics atomically.
        """
        meta = self.dissect_packet(packet, interface)
        if not meta:
            return None

        with self._lock:
            # Update counters
            self._total_packets += 1
            self._total_bytes += meta.length
            self._protocol_counts[meta.protocol] = self._protocol_counts.get(meta.protocol, 0) + 1
            self._protocol_bytes[meta.protocol] = self._protocol_bytes.get(meta.protocol, 0) + meta.length

            # Maintain recent packet window (last 200 packets for live feed)
            self._recent_packets.append(meta)
            if len(self._recent_packets) > 200:
                self._recent_packets.pop(0)

            # Update flows (requires IP endpoints)
            if meta.src_ip and meta.dst_ip:
                flow_id, is_fwd = canonical_flow_key(
                    meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port, meta.protocol
                )

                flow = self._flows.get(flow_id)
                if not flow:
                    flow = NetworkFlow(
                        flow_id=flow_id,
                        src_ip=meta.src_ip if is_fwd else meta.dst_ip,
                        dst_ip=meta.dst_ip if is_fwd else meta.src_ip,
                        src_port=meta.src_port if is_fwd else meta.dst_port,
                        dst_port=meta.dst_port if is_fwd else meta.src_port,
                        protocol=meta.protocol,
                        interface=interface,
                        first_seen=meta.timestamp,
                        last_seen=meta.timestamp
                    )
                    self._flows[flow_id] = flow

                # Update flow stats
                flow.last_seen = meta.timestamp
                if is_fwd:
                    flow.packets_forward += 1
                    flow.bytes_forward += meta.length
                else:
                    flow.packets_reverse += 1
                    flow.bytes_reverse += meta.length

                # Update TCP flags & State
                for flag in meta.tcp_flags:
                    flow.tcp_flags_observed.add(flag)

                if meta.protocol in ("TCP", "TLS/HTTPS", "HTTP"):
                    if "RST" in meta.tcp_flags:
                        flow.state = "RESET"
                    elif "FIN" in meta.tcp_flags:
                        flow.state = "CLOSED"
                    elif "SYN" in flow.tcp_flags_observed and "ACK" in flow.tcp_flags_observed:
                        flow.state = "ESTABLISHED"
                    elif "SYN" in flow.tcp_flags_observed:
                        flow.state = "SYN_SENT"
                elif meta.protocol == "UDP":
                    flow.state = "UDP_ACTIVE"

                if meta.dns_query:
                    flow.dns_query = meta.dns_query
                if meta.tls_sni:
                    flow.tls_sni = meta.tls_sni

        return meta

    def prune_stale_flows(self, max_age_sec: Optional[float] = None) -> int:
        """Remove inactive flows exceeding timeout."""
        timeout = max_age_sec or self.flow_timeout_sec
        now = time.time()
        pruned = 0
        with self._lock:
            stale_keys = [
                fid for fid, fl in self._flows.items()
                if (now - fl.last_seen) > timeout
            ]
            for fid in stale_keys:
                del self._flows[fid]
                pruned += 1
        return pruned

    def get_active_flows(self, limit: int = 50) -> List[NetworkFlow]:
        """Retrieve most recently active flows."""
        with self._lock:
            sorted_flows = sorted(
                self._flows.values(),
                key=lambda f: f.last_seen,
                reverse=True
            )
            return sorted_flows[:limit]

    def get_protocol_distribution(self) -> Dict[str, Any]:
        """Calculate protocol packet and byte distribution percentages."""
        with self._lock:
            total_pkts = max(1, self._total_packets)
            total_bytes = max(1, self._total_bytes)

            distribution = {}
            for proto, count in self._protocol_counts.items():
                b_count = self._protocol_bytes.get(proto, 0)
                distribution[proto] = {
                    "packet_count": count,
                    "byte_count": b_count,
                    "packet_pct": round((count / total_pkts) * 100.0, 2),
                    "byte_pct": round((b_count / total_bytes) * 100.0, 2)
                }
            return {
                "total_packets": self._total_packets,
                "total_bytes": self._total_bytes,
                "protocols": distribution
            }

    def get_recent_packets(self, limit: int = 25) -> List[PacketMetadata]:
        """Retrieve most recently observed packets."""
        with self._lock:
            return list(reversed(self._recent_packets[-limit:]))
