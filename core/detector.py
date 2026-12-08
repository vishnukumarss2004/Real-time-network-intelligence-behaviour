"""
RTNIS - Real-Time Network Intelligence System
Module: core/detector.py
Responsibility: Phase 4 - Explainable Security Anomaly Detection Engine

Features:
- Three-tier severity classification: LOW, MEDIUM, HIGH
- Evidence-based, explainable detection rules:
  • HIGH: TCP SYN Port Scans (multi-port probe detection)
  • HIGH: Threat-Intelligence Watchlist IP interactions
  • HIGH: Suspicious ARP Conflicts / Spoofing signatures
  • MEDIUM: Connection Spikes (excessive churn in short window)
  • MEDIUM: Repeated attempts to suspicious non-standard service ports
  • LOW: Abnormal DNS Request Rate Spikes
  • LOW: Unusual Outbound Traffic on legacy unencrypted ports
- Intelligent deduplication and cooldown mechanism to prevent alert fatigue
- Structured alerts containing timestamp, interface, endpoints, severity, reason,
  evidence, and recommended action
"""

from __future__ import annotations

import time
import uuid
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any
from collections import deque
from threading import Lock

from .flows import PacketMetadata
from config import NetworkConfig, DEFAULT_CONFIG


# =====================================================================
# Severity Enums and Data Models
# =====================================================================

class AlertSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass
class SecurityAlert:
    """Standardized, explainable security alert."""
    alert_id: str
    timestamp: float
    severity: AlertSeverity
    interface: str
    rule_name: str
    reason: str
    evidence: str
    recommended_action: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: str = "OTHER"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    acknowledged: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "time_formatted": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "severity": self.severity.value,
            "interface": self.interface,
            "rule_name": self.rule_name,
            "reason": self.reason,
            "evidence": self.evidence,
            "recommended_action": self.recommended_action,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "acknowledged": self.acknowledged,
        }


# =====================================================================
# Anomaly Detection Engine
# =====================================================================

class AnomalyDetector:
    """
    Continuous rule-based detection engine that inspects packet streams,
    tracks temporal windows, and produces evidence-backed alerts.
    """

    SUSPICIOUS_PORTS = {4444, 1337, 31337, 5555, 6667, 8888, 9999}
    LEGACY_PLAINTEXT_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP"}

    def __init__(self, config: Optional[NetworkConfig] = None, cooldown_sec: float = 15.0):
        self.config = config or DEFAULT_CONFIG
        self.cooldown_sec = cooldown_sec

        # Alert storage & deduplication
        self._alerts: List[SecurityAlert] = []
        self._alert_cooldowns: Dict[str, float] = {}  # {dedup_key: last_alert_time}

        # Sliding window state trackers
        self._syn_probes: deque = deque()   # (timestamp, src_ip, dst_ip, dport)
        self._conn_history: deque = deque()  # (timestamp, src_ip, dst_ip, dport)
        self._dns_queries: deque = deque()  # (timestamp, qname)
        self._arp_ip_to_mac: Dict[str, str] = {}  # {ip: mac}

        self._lock = Lock()

    def _should_suppress_alert(self, dedup_key: str, now: float) -> bool:
        """Check if an identical alert was emitted within cooldown window."""
        last_time = self._alert_cooldowns.get(dedup_key)
        if last_time and (now - last_time) < self.cooldown_sec:
            return True
        self._alert_cooldowns[dedup_key] = now
        return False

    def inspect_packet(self, meta: PacketMetadata) -> List[SecurityAlert]:
        """
        Evaluate a single packet's metadata against all explainable detection rules.
        Returns a list of any newly triggered security alerts.
        """
        new_alerts: List[SecurityAlert] = []
        now = meta.timestamp or time.time()

        with self._lock:
            # -------------------------------------------------------------
            # Rule 1 [HIGH]: Threat-Intelligence Watchlist IP Interaction
            # -------------------------------------------------------------
            watchlist = set(self.config.watchlist_ips)
            target_ip = meta.dst_ip or meta.src_ip
            if target_ip and target_ip in watchlist:
                dedup_key = f"watchlist:{target_ip}"
                if not self._should_suppress_alert(dedup_key, now):
                    new_alerts.append(SecurityAlert(
                        alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                        timestamp=now,
                        severity=AlertSeverity.HIGH,
                        interface=meta.interface,
                        rule_name="THREAT_INTEL_WATCHLIST_MATCH",
                        src_ip=meta.src_ip,
                        dst_ip=meta.dst_ip,
                        protocol=meta.protocol,
                        src_port=meta.src_port,
                        dst_port=meta.dst_port,
                        reason="HIGH — Strong indicators of malicious network activity (Watchlist Match).",
                        evidence=(
                            f"Observed network connection involving IP '{target_ip}' which is listed on the "
                            f"configured threat-intelligence indicator watchlist."
                        ),
                        recommended_action=(
                            "Terminate the associated application/process immediately. Isolate the affected "
                            "connection or adapter, review local socket origins (`ss -tp`), and run a malware scan."
                        )
                    ))

            # -------------------------------------------------------------
            # Rule 2 [HIGH]: TCP SYN Port Scan Detection
            # -------------------------------------------------------------
            if meta.protocol in ("TCP", "TLS/HTTPS", "HTTP") and "SYN" in meta.tcp_flags and "ACK" not in meta.tcp_flags:
                if meta.src_ip and meta.dst_ip and meta.dst_port:
                    self._syn_probes.append((now, meta.src_ip, meta.dst_ip, meta.dst_port))

                    # Prune samples older than 3 seconds
                    while self._syn_probes and (now - self._syn_probes[0][0]) > 3.0:
                        self._syn_probes.popleft()

                    # Group probes by (src_ip, dst_ip)
                    probes_by_target: Dict[Tuple[str, str], Set[int]] = {}
                    for _, s_ip, d_ip, d_port in self._syn_probes:
                        key = (s_ip, d_ip)
                        if key not in probes_by_target:
                            probes_by_target[key] = set()
                        probes_by_target[key].add(d_port)

                    for (s_ip, d_ip), target_ports in probes_by_target.items():
                        if len(target_ports) >= self.config.syn_scan_threshold:
                            dedup_key = f"syn_scan:{s_ip}->{d_ip}"
                            if not self._should_suppress_alert(dedup_key, now):
                                new_alerts.append(SecurityAlert(
                                    alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                                    timestamp=now,
                                    severity=AlertSeverity.HIGH,
                                    interface=meta.interface,
                                    rule_name="TCP_SYN_PORT_SCAN",
                                    src_ip=s_ip,
                                    dst_ip=d_ip,
                                    protocol="TCP",
                                    src_port=meta.src_port,
                                    dst_port=meta.dst_port,
                                    reason="HIGH — Possible TCP SYN port scan detected.",
                                    evidence=(
                                        f"Detected {len(target_ports)} SYN connection probes to distinct destination ports "
                                        f"on target host {d_ip} within 3.0 seconds (threshold: {self.config.syn_scan_threshold})."
                                    ),
                                    recommended_action=(
                                        "Determine whether a local network scanner (e.g. Nmap) is active. If unexpected, "
                                        "block the source IP address in firewall rules and inspect recent outbound processes."
                                    )
                                ))

            # -------------------------------------------------------------
            # Rule 3 [HIGH]: Suspicious ARP Changes or Conflicts
            # -------------------------------------------------------------
            if meta.protocol == "ARP" and meta.src_ip and meta.src_mac:
                existing_mac = self._arp_ip_to_mac.get(meta.src_ip)
                if existing_mac and existing_mac.lower() != meta.src_mac.lower():
                    dedup_key = f"arp_conflict:{meta.src_ip}"
                    if not self._should_suppress_alert(dedup_key, now):
                        new_alerts.append(SecurityAlert(
                            alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                            timestamp=now,
                            severity=AlertSeverity.HIGH,
                            interface=meta.interface,
                            rule_name="ARP_SPOOFING_OR_CONFLICT",
                            src_ip=meta.src_ip,
                            protocol="ARP",
                            reason="HIGH — Suspicious ARP changes or conflict detected (Possible ARP Spoofing).",
                            evidence=(
                                f"IP address {meta.src_ip} was previously mapped to MAC '{existing_mac}', but a packet was "
                                f"received claiming MAC '{meta.src_mac}' for the same IP."
                            ),
                            recommended_action=(
                                "Inspect local neighbor cache (`ip neigh` or `arp -a`). Contact your network administrator "
                                "to verify if an IP address conflict or rogue ARP-poisoning tool is operating on the subnet."
                            )
                        ))
                self._arp_ip_to_mac[meta.src_ip] = meta.src_mac

            # -------------------------------------------------------------
            # Rule 4 [MEDIUM]: Unusual Connection Spikes
            # -------------------------------------------------------------
            if meta.src_ip and meta.dst_ip and meta.dst_port:
                self._conn_history.append((now, meta.src_ip, meta.dst_ip, meta.dst_port))
                # Prune older than 2 seconds
                while self._conn_history and (now - self._conn_history[0][0]) > 2.0:
                    self._conn_history.popleft()

                if len(self._conn_history) >= self.config.connection_spike_threshold:
                    dedup_key = f"conn_spike:{meta.src_ip}"
                    if not self._should_suppress_alert(dedup_key, now):
                        new_alerts.append(SecurityAlert(
                            alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                            timestamp=now,
                            severity=AlertSeverity.MEDIUM,
                            interface=meta.interface,
                            rule_name="UNUSUAL_CONNECTION_SPIKE",
                            src_ip=meta.src_ip,
                            dst_ip=meta.dst_ip,
                            protocol=meta.protocol,
                            reason="MEDIUM — Unusual connection spike detected.",
                            evidence=(
                                f"Observed {len(self._conn_history)} connection attempts within a 2-second sliding window "
                                f"(threshold: {self.config.connection_spike_threshold})."
                            ),
                            recommended_action=(
                                "Review open connections (`ss -tp` or `netstat -ano`). Check for peer-to-peer applications, "
                                "cloud synchronization tools, or anomalous scripts generating connection bursts."
                            )
                        ))

            # -------------------------------------------------------------
            # Rule 5 [MEDIUM]: Repeated Connection Attempts to Suspicious Ports
            # -------------------------------------------------------------
            if meta.dst_port and meta.dst_port in self.SUSPICIOUS_PORTS:
                dedup_key = f"suspicious_port:{meta.dst_ip}:{meta.dst_port}"
                if not self._should_suppress_alert(dedup_key, now):
                    new_alerts.append(SecurityAlert(
                        alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                        timestamp=now,
                        severity=AlertSeverity.MEDIUM,
                        interface=meta.interface,
                        rule_name="SUSPICIOUS_PORT_ACCESS",
                        src_ip=meta.src_ip,
                        dst_ip=meta.dst_ip,
                        protocol=meta.protocol,
                        src_port=meta.src_port,
                        dst_port=meta.dst_port,
                        reason="MEDIUM — Connection attempt to suspicious non-standard port.",
                        evidence=(
                            f"Observed {meta.protocol} traffic directed to destination port {meta.dst_port} on {meta.dst_ip}, "
                            f"frequently associated with remote shells, backdoors, or unencrypted test services."
                        ),
                        recommended_action=(
                            "Verify destination service legitimacy. Ensure credentials or sensitive system information "
                            "are not being transmitted to untrusted test ports."
                        )
                    ))

            # -------------------------------------------------------------
            # Rule 6 [LOW]: Abnormal DNS Request Rates
            # -------------------------------------------------------------
            if meta.protocol == "DNS" and meta.dns_query:
                self._dns_queries.append((now, meta.dns_query))
                # Prune older than 5 seconds
                while self._dns_queries and (now - self._dns_queries[0][0]) > 5.0:
                    self._dns_queries.popleft()

                # High rate: > 25 queries in 5 seconds (5+ queries/sec continuous)
                if len(self._dns_queries) >= 25:
                    dedup_key = "dns_rate_spike"
                    if not self._should_suppress_alert(dedup_key, now):
                        new_alerts.append(SecurityAlert(
                            alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                            timestamp=now,
                            severity=AlertSeverity.LOW,
                            interface=meta.interface,
                            rule_name="ABNORMAL_DNS_RATE_SPIKE",
                            src_ip=meta.src_ip,
                            dst_ip=meta.dst_ip,
                            protocol="DNS",
                            reason="LOW — Unusual increase in DNS requests.",
                            evidence=(
                                f"Observed {len(self._dns_queries)} DNS queries in the last 5.0 seconds. "
                                f"Example recent query: '{meta.dns_query}'."
                            ),
                            recommended_action=(
                                "Inspect active web browsers and background services for aggressive pre-fetching, "
                                "DNS tunneling, or newly spawned domain resolution scripts."
                            )
                        ))

            # -------------------------------------------------------------
            # Rule 7 [LOW]: Legacy Plaintext Outbound Connections
            # -------------------------------------------------------------
            if meta.dst_port and meta.dst_port in self.LEGACY_PLAINTEXT_PORTS:
                proto_name = self.LEGACY_PLAINTEXT_PORTS[meta.dst_port]
                dedup_key = f"legacy_port:{meta.dst_ip}:{meta.dst_port}"
                if not self._should_suppress_alert(dedup_key, now):
                    new_alerts.append(SecurityAlert(
                        alert_id=f"alt-{uuid.uuid4().hex[:8]}",
                        timestamp=now,
                        severity=AlertSeverity.LOW,
                        interface=meta.interface,
                        rule_name="LEGACY_PLAINTEXT_PROTOCOL",
                        src_ip=meta.src_ip,
                        dst_ip=meta.dst_ip,
                        protocol=meta.protocol,
                        src_port=meta.src_port,
                        dst_port=meta.dst_port,
                        reason=f"LOW — Outbound connection using unencrypted legacy protocol ({proto_name}).",
                        evidence=(
                            f"Traffic observed on port {meta.dst_port} ({proto_name}) to {meta.dst_ip}. "
                            f"Credentials and payload data on this port are unencrypted."
                        ),
                        recommended_action=(
                            f"Upgrade connection to an encrypted alternative (e.g., SSH instead of Telnet, SFTP/FTPS "
                            f"instead of FTP) to protect credentials from network eavesdropping."
                        )
                    ))

            # Record all emitted alerts into history
            for a in new_alerts:
                self._alerts.append(a)
                if len(self._alerts) > 500:
                    self._alerts.pop(0)

        return new_alerts

    def get_recent_alerts(self, limit: int = 50) -> List[SecurityAlert]:
        """Retrieve most recent alerts in reverse chronological order."""
        with self._lock:
            return list(reversed(self._alerts[-limit:]))

    def get_severity_counts(self) -> Dict[str, int]:
        """Get summary breakdown of alerts by severity."""
        with self._lock:
            counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "TOTAL": len(self._alerts)}
            for a in self._alerts:
                counts[a.severity.value] = counts.get(a.severity.value, 0) + 1
            return counts

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert as acknowledged by user."""
        with self._lock:
            for a in self._alerts:
                if a.alert_id == alert_id:
                    a.acknowledged = True
                    return True
        return False

    def clear_alerts(self):
        """Clear alert history."""
        with self._lock:
            self._alerts.clear()
            self._alert_cooldowns.clear()
