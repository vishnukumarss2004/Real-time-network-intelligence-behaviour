"""
RTNIS - Real-Time Network Intelligence System Configuration
"""
from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class NetworkConfig:
    # Sampling interval in seconds for bandwidth and throughput calculation
    sample_interval: float = 1.0

    # Preferred interface names to track (None means auto-detect all physical interfaces)
    tracked_interfaces: List[str] = field(default_factory=lambda: ["eno1", "wlan0", "lo"])

    # Health check ping / latency probe targets (reliable, non-intrusive DNS resolvers)
    health_probe_hosts: List[str] = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])

    # Health score thresholds
    latency_thresholds: Dict[str, float] = field(default_factory=lambda: {
        "good_ms": 50.0,
        "fair_ms": 150.0,
        "poor_ms": 300.0
    })

    packet_loss_thresholds: Dict[str, float] = field(default_factory=lambda: {
        "good_pct": 1.0,
        "fair_pct": 5.0,
        "poor_pct": 15.0
    })

    # Anomaly detection thresholds
    syn_scan_threshold: int = 15           # SYN packets to distinct ports within 2 seconds
    dns_spike_ratio: float = 3.5           # Ratio of current DNS query rate vs 1-min baseline
    connection_spike_threshold: int = 25    # New connection attempts in 2-second window
    watchlist_ips: List[str] = field(default_factory=lambda: [
        "198.51.100.14",  # RFC 5737 Test Net 2 (example threat-intel indicator)
        "203.0.113.88",   # RFC 5737 Test Net 3 (example threat-intel indicator)
    ])

    # Network Failover settings (Safe by default)
    auto_failover_enabled: bool = False
    failover_verification_timeout_sec: float = 5.0
    failover_consecutive_poor_checks: int = 3

    # Web Dashboard
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 5000
    debug_mode: bool = False

DEFAULT_CONFIG = NetworkConfig()
