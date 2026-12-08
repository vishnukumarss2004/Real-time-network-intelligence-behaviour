"""
RTNIS - Real-Time Network Intelligence System
Module: core/health.py
Responsibility: Phase 3 - Connection Quality Assessment and Network Health Scoring

Features:
- Active non-intrusive latency & jitter probing (ICMP & TCP connect fallback)
- Interface-bound probing (evaluates Ethernet and Wi-Fi independently)
- Packet loss tracking over a sliding history window
- Jitter calculation (mean deviation between successive RTT probes)
- Interface error and packet drop correlation from kernel counters
- Health rating classifier: GOOD, FAIR, POOR, DISCONNECTED with explainable reasons
- Configurable performance thresholds
- Optional, non-saturating controlled throughput benchmark
"""

from __future__ import annotations

import time
import socket
import subprocess
import threading
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any
from collections import deque

from .interfaces import InterfaceMonitor, InterfaceSnapshot, BandwidthRate, format_bytes, format_speed
from config import NetworkConfig, DEFAULT_CONFIG


# =====================================================================
# Health Enums and Data Models
# =====================================================================

class HealthStatus(str, Enum):
    GOOD = "GOOD"
    FAIR = "FAIR"
    POOR = "POOR"
    DISCONNECTED = "DISCONNECTED"


@dataclass
class ProbeSample:
    """A single latency and loss measurement."""
    timestamp: float
    target: str
    rtt_ms: Optional[float]
    success: bool


@dataclass
class InterfaceHealth:
    """Comprehensive health assessment for a specific network interface."""
    interface_name: str
    status: HealthStatus
    is_connected: bool
    latency_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    packet_loss_pct: float = 0.0
    upload_mbps: float = 0.0
    download_mbps: float = 0.0
    upload_formatted: str = "0.00 B/s (0.00 Mbps)"
    download_formatted: str = "0.00 B/s (0.00 Mbps)"
    drop_count_in: int = 0
    drop_count_out: int = 0
    error_count_in: int = 0
    error_count_out: int = 0
    stability_score: float = 100.0  # 0 to 100%
    last_evaluated: float = field(default_factory=time.time)
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "interface_name": self.interface_name,
            "status": self.status.value,
            "is_connected": self.is_connected,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "jitter_ms": round(self.jitter_ms, 2) if self.jitter_ms is not None else None,
            "packet_loss_pct": round(self.packet_loss_pct, 1),
            "upload_mbps": round(self.upload_mbps, 3),
            "download_mbps": round(self.download_mbps, 3),
            "upload_formatted": self.upload_formatted,
            "download_formatted": self.download_formatted,
            "drop_count_in": self.drop_count_in,
            "drop_count_out": self.drop_count_out,
            "error_count_in": self.error_count_in,
            "error_count_out": self.error_count_out,
            "stability_score": round(self.stability_score, 1),
            "last_evaluated": self.last_evaluated,
            "reasons": self.reasons,
        }


# =====================================================================
# Quality Probe Engine
# =====================================================================

class QualityProber:
    """
    Executes lightweight latency, jitter, and packet loss measurements.
    Prefers OS ping with interface binding; falls back to TCP connect probes.
    """

    def __init__(self, targets: Optional[List[str]] = None, timeout_sec: float = 1.0):
        self.targets = targets or ["1.1.1.1", "8.8.8.8"]
        self.timeout_sec = timeout_sec

    def probe_icmp(self, target: str, interface: Optional[str] = None) -> Optional[float]:
        """
        Measure RTT latency via OS ping bound to a specific interface.
        Returns round-trip time in milliseconds, or None if packet was lost.
        """
        try:
            cmd = ["ping", "-c", "1", "-W", str(int(self.timeout_sec))]
            if interface and interface != "lo":
                cmd.extend(["-I", interface])
            cmd.append(target)

            res = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout_sec + 0.5
            )
            if res.returncode == 0:
                # Parse rtt min/avg/max/mdev = 16.806/16.806/16.806/0.000 ms
                for line in res.stdout.splitlines():
                    if "rtt " in line or "round-trip " in line:
                        parts = line.split("=")[-1].strip().split("/")
                        if len(parts) >= 2:
                            return float(parts[1])
            return None
        except Exception:
            return None

    def probe_tcp(self, target: str, port: int = 53) -> Optional[float]:
        """
        Fallback latency probe using TCP connect handshakes.
        Works across all operating systems without special socket privileges.
        """
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((target, port), timeout=self.timeout_sec)
            s.close()
            return (time.perf_counter() - t0) * 1000.0
        except Exception:
            return None

    def execute_probe(self, target: str, interface: Optional[str] = None) -> ProbeSample:
        """Run ICMP probe, falling back to TCP connect probe if needed."""
        now = time.time()
        rtt = self.probe_icmp(target, interface)
        if rtt is None and (not interface or interface == "wlan0"):
            rtt = self.probe_tcp(target, port=53)

        return ProbeSample(
            timestamp=now,
            target=target,
            rtt_ms=rtt,
            success=(rtt is not None)
        )


# =====================================================================
# Health Evaluator & Classifier
# =====================================================================

class HealthEvaluator:
    """
    Assesses connection quality and assigns explainable health scores:
    GOOD, FAIR, POOR, or DISCONNECTED.
    """

    def __init__(self, config: Optional[NetworkConfig] = None):
        self.config = config or DEFAULT_CONFIG
        self.prober = QualityProber(targets=self.config.health_probe_hosts)
        # History of recent probe samples per interface: {iface_name: deque of ProbeSample}
        self._probe_history: Dict[str, deque] = {}
        self._last_rtt: Dict[str, float] = {}
        self._lock = threading.Lock()

    def evaluate_interface(
        self,
        snapshot: InterfaceSnapshot,
        force_probe: bool = True
    ) -> InterfaceHealth:
        """
        Evaluate an interface snapshot and produce an InterfaceHealth report.
        """
        iface = snapshot.name

        with self._lock:
            if iface not in self._probe_history:
                self._probe_history[iface] = deque(maxlen=10)

        reasons: List[str] = []

        # 1. Physical / Carrier State Check
        if not snapshot.is_up:
            return InterfaceHealth(
                interface_name=iface,
                status=HealthStatus.DISCONNECTED,
                is_connected=False,
                stability_score=0.0,
                reasons=[f"Interface '{iface}' is DOWN (no carrier or cable disconnected)."]
            )

        if not snapshot.ipv4_addresses and not snapshot.ipv6_addresses:
            return InterfaceHealth(
                interface_name=iface,
                status=HealthStatus.DISCONNECTED,
                is_connected=False,
                stability_score=10.0,
                reasons=[f"Interface '{iface}' is UP but has no IP address assigned (awaiting DHCP/Static config)."]
            )

        # 2. Latency, Jitter, and Packet Loss Probing
        target = self.config.health_probe_hosts[0] if self.config.health_probe_hosts else "1.1.1.1"
        sample = self.prober.execute_probe(target, interface=iface)

        with self._lock:
            history = self._probe_history[iface]
            history.append(sample)

            # Calculate packet loss over history window
            total_samples = len(history)
            failed_samples = sum(1 for s in history if not s.success)
            loss_pct = (failed_samples / total_samples) * 100.0 if total_samples > 0 else 0.0

            # Calculate Jitter (|RTT_n - RTT_n-1|)
            jitter_ms: Optional[float] = None
            if sample.success and sample.rtt_ms is not None:
                prev_rtt = self._last_rtt.get(iface)
                if prev_rtt is not None:
                    jitter_ms = abs(sample.rtt_ms - prev_rtt)
                self._last_rtt[iface] = sample.rtt_ms

        # 3. Throughput metrics from snapshot rate
        upload_mbps = snapshot.rate.upload_mbps if snapshot.rate else 0.0
        download_mbps = snapshot.rate.download_mbps if snapshot.rate else 0.0
        up_formatted = snapshot.rate.upload_formatted if snapshot.rate else "0.00 B/s (0.00 Mbps)"
        down_formatted = snapshot.rate.download_formatted if snapshot.rate else "0.00 B/s (0.00 Mbps)"

        # 4. Kernel Drop and Error Checks
        drops_in = snapshot.dropin
        drops_out = snapshot.dropout
        errs_in = snapshot.errin
        errs_out = snapshot.errout

        # 5. Stability & Quality Scoring Algorithm
        latency_val = sample.rtt_ms
        good_lat = self.config.latency_thresholds.get("good_ms", 50.0)
        fair_lat = self.config.latency_thresholds.get("fair_ms", 150.0)
        poor_lat = self.config.latency_thresholds.get("poor_ms", 300.0)

        good_loss = self.config.packet_loss_thresholds.get("good_pct", 1.0)
        fair_loss = self.config.packet_loss_thresholds.get("fair_pct", 5.0)
        poor_loss = self.config.packet_loss_thresholds.get("poor_pct", 15.0)

        status: HealthStatus
        stability = 100.0

        if not sample.success and loss_pct >= 90.0:
            status = HealthStatus.DISCONNECTED
            stability = 0.0
            reasons.append(f"Probe failure: 100% packet loss to external gateway / DNS resolver ({target}).")
        elif loss_pct >= poor_loss or (latency_val and latency_val >= poor_lat):
            status = HealthStatus.POOR
            stability = max(20.0, 100.0 - (loss_pct * 3.0) - (latency_val / 10.0 if latency_val else 30.0))
            if loss_pct >= poor_loss:
                reasons.append(f"Severe packet loss detected ({loss_pct:.1f}% exceeds threshold {poor_loss}%).")
            if latency_val and latency_val >= poor_lat:
                reasons.append(f"Critical latency spike ({latency_val:.1f} ms exceeds poor threshold {poor_lat} ms).")
        elif loss_pct >= fair_loss or (latency_val and latency_val >= fair_lat) or (drops_in + drops_out > 500):
            status = HealthStatus.FAIR
            stability = max(50.0, 100.0 - (loss_pct * 2.0) - (latency_val / 15.0 if latency_val else 15.0))
            if loss_pct >= fair_loss:
                reasons.append(f"Elevated packet loss ({loss_pct:.1f}% exceeds fair threshold {fair_loss}%).")
            if latency_val and latency_val >= fair_lat:
                reasons.append(f"Moderate latency increase ({latency_val:.1f} ms exceeds baseline {fair_lat} ms).")
            if drops_in + drops_out > 500:
                reasons.append(f"High cumulative packet drop count (In: {drops_in}, Out: {drops_out}).")
        else:
            status = HealthStatus.GOOD
            stability = min(100.0, max(85.0, 100.0 - (loss_pct * 1.5)))
            reasons.append(f"Latency is nominal ({latency_val:.1f} ms to {target})." if latency_val else "Connection is responsive.")
            reasons.append(f"Zero packet loss across recent probes (0.0%)." if loss_pct == 0.0 else f"Nominal loss ({loss_pct:.1f}%).")

        if snapshot.has_default_gateway:
            reasons.append(f"Active default route via {snapshot.default_gateway}.")
        if jitter_ms is not None and jitter_ms > 20.0:
            reasons.append(f"Measurable jitter observed: {jitter_ms:.1f} ms variance.")

        return InterfaceHealth(
            interface_name=iface,
            status=status,
            is_connected=True,
            latency_ms=latency_val,
            jitter_ms=jitter_ms,
            packet_loss_pct=loss_pct,
            upload_mbps=upload_mbps,
            download_mbps=download_mbps,
            upload_formatted=up_formatted,
            download_formatted=down_formatted,
            drop_count_in=drops_in,
            drop_count_out=drops_out,
            error_count_in=errs_in,
            error_count_out=errs_out,
            stability_score=stability,
            reasons=reasons
        )

    def evaluate_all(self, monitor: InterfaceMonitor) -> Dict[str, InterfaceHealth]:
        """Evaluate all active interfaces discovered by InterfaceMonitor."""
        snapshots = monitor.get_all_interfaces()
        results = {}
        for iface_name, snap in snapshots.items():
            results[iface_name] = self.evaluate_interface(snap)
        return results


# =====================================================================
# Optional Controlled Throughput Benchmark
# =====================================================================

def run_controlled_download_test(
    test_url: str = "http://speed.cloudflare.com/__down?bytes=5000000",
    max_bytes: int = 5_000_000,
    timeout_sec: float = 5.0
) -> Dict[str, Any]:
    """
    Perform an optional, controlled, lightweight download test.
    Downloads a small fixed block (default 5 MB) without saturating the link.
    """
    import urllib.request

    t0 = time.perf_counter()
    bytes_downloaded = 0
    try:
        req = urllib.request.Request(test_url, headers={"User-Agent": "RTNIS-SpeedCheck/1.0"})
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                bytes_downloaded += len(chunk)
                if bytes_downloaded >= max_bytes:
                    break
        duration = max(0.001, time.perf_counter() - t0)
        bytes_per_sec = bytes_downloaded / duration
        mbps = (bytes_per_sec * 8.0) / 1_000_000.0

        return {
            "success": True,
            "bytes_transferred": bytes_downloaded,
            "duration_sec": round(duration, 2),
            "speed_formatted": format_speed(bytes_per_sec),
            "speed_mbps": round(mbps, 2),
            "note": "Measured application throughput over HTTP download."
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e),
            "bytes_transferred": bytes_downloaded,
            "speed_formatted": "0.00 B/s (0.00 Mbps)",
            "speed_mbps": 0.0
        }
