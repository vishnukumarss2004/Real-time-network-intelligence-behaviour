"""
RTNIS - Real-Time Network Intelligence System
Module: core/interfaces.py
Responsibility: Phase 1 - Network Interface Inspection and Statistics Collection

Features:
- Discovery of available network interfaces (Ethernet, Wi-Fi, Loopback, Virtual)
- Live status, MTU, speed, carrier state, and hardware (MAC) address
- IPv4 and IPv6 address extraction with subnet masks
- Default gateway identification and route mapping
- Cumulative I/O counters: bytes sent/recv, packets sent/recv, drop/error counts
- High-precision bandwidth rate (B/s, KB/s, Mbps) and packet rate (packets/sec) calculation
- Ethernet vs. Wi-Fi side-by-side comparison
- Host IP catalog to distinguish local host traffic from other network devices
"""

from __future__ import annotations

import os
import sys
import time
import socket
import struct
import platform
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Set, Any
import psutil


# =====================================================================
# Data Structures
# =====================================================================

@dataclass
class AddressInfo:
    """Represents a network layer address assigned to an interface."""
    family: str            # 'IPv4', 'IPv6', 'MAC'
    address: str
    netmask: Optional[str] = None
    broadcast: Optional[str] = None


@dataclass
class BandwidthRate:
    """Represents real-time calculated traffic rates over a measurement interval."""
    bytes_sent_per_sec: float = 0.0
    bytes_recv_per_sec: float = 0.0
    packets_sent_per_sec: float = 0.0
    packets_recv_per_sec: float = 0.0
    upload_mbps: float = 0.0
    download_mbps: float = 0.0
    duration_sec: float = 1.0

    @property
    def upload_formatted(self) -> str:
        return format_speed(self.bytes_sent_per_sec)

    @property
    def download_formatted(self) -> str:
        return format_speed(self.bytes_recv_per_sec)

    @property
    def packet_rate_formatted(self) -> str:
        return f"↑ {self.packets_sent_per_sec:,.1f} pps | ↓ {self.packets_recv_per_sec:,.1f} pps"


@dataclass
class InterfaceSnapshot:
    """Point-in-time snapshot of an interface's configuration and metrics."""
    name: str
    media_type: str         # 'ethernet', 'wifi', 'loopback', 'virtual', 'unknown'
    status: str             # 'UP', 'DOWN', 'DORMANT', 'UNKNOWN'
    is_up: bool
    speed_mbps: int         # 0 if unknown/unsupported by driver
    mtu: int
    mac_address: Optional[str] = None
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    addresses: List[AddressInfo] = field(default_factory=list)
    default_gateway: Optional[str] = None
    has_default_gateway: bool = False

    # Cumulative counters from kernel
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    errin: int = 0
    errout: int = 0
    dropin: int = 0
    dropout: int = 0

    # Timestamp of snapshot
    timestamp: float = field(default_factory=time.time)

    # Dynamic rate calculation (populated when comparing against prior snapshot)
    rate: Optional[BandwidthRate] = None

    @property
    def total_bytes_formatted(self) -> str:
        return f"↑ {format_bytes(self.bytes_sent)} | ↓ {format_bytes(self.bytes_recv)}"

    @property
    def total_packets_formatted(self) -> str:
        return f"↑ {self.packets_sent:,} pkts | ↓ {self.packets_recv:,} pkts"

    @property
    def errors_and_drops_formatted(self) -> str:
        return f"Errors: [In: {self.errin}, Out: {self.errout}] Drops: [In: {self.dropin}, Out: {self.dropout}]"

    def to_dict(self) -> Dict[str, Any]:
        """Convert snapshot to JSON-serializable dictionary."""
        return {
            "name": self.name,
            "media_type": self.media_type,
            "status": self.status,
            "is_up": self.is_up,
            "speed_mbps": self.speed_mbps,
            "mtu": self.mtu,
            "mac_address": self.mac_address,
            "ipv4_addresses": self.ipv4_addresses,
            "ipv6_addresses": self.ipv6_addresses,
            "default_gateway": self.default_gateway,
            "has_default_gateway": self.has_default_gateway,
            "bytes_sent": self.bytes_sent,
            "bytes_recv": self.bytes_recv,
            "packets_sent": self.packets_sent,
            "packets_recv": self.packets_recv,
            "errin": self.errin,
            "errout": self.errout,
            "dropin": self.dropin,
            "dropout": self.dropout,
            "timestamp": self.timestamp,
            "rate": {
                "upload_mbps": self.rate.upload_mbps if self.rate else 0.0,
                "download_mbps": self.rate.download_mbps if self.rate else 0.0,
                "upload_formatted": self.rate.upload_formatted if self.rate else "0.0 B/s (0.00 Mbps)",
                "download_formatted": self.rate.download_formatted if self.rate else "0.0 B/s (0.00 Mbps)",
                "packets_sent_per_sec": self.rate.packets_sent_per_sec if self.rate else 0.0,
                "packets_recv_per_sec": self.rate.packets_recv_per_sec if self.rate else 0.0,
            } if self.rate else None,
        }


@dataclass
class InterfaceComparison:
    """Side-by-side comparison between Ethernet and Wi-Fi interfaces."""
    ethernet: Optional[InterfaceSnapshot]
    wifi: Optional[InterfaceSnapshot]
    active_primary: Optional[str]
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ethernet": self.ethernet.to_dict() if self.ethernet else None,
            "wifi": self.wifi.to_dict() if self.wifi else None,
            "active_primary": self.active_primary,
            "notes": self.notes
        }


# =====================================================================
# Unit Formatting Utilities
# =====================================================================

def format_bytes(num_bytes: float) -> str:
    """Format raw byte counts into human-readable strings (e.g., KB, MB, GB)."""
    if num_bytes < 0:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if abs(num_bytes) < 1024.0:
            return f"{num_bytes:.2f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.2f} PB"


def format_speed(bytes_per_sec: float) -> str:
    """Format throughput in both Byte-rate (e.g. KB/s) and Bit-rate (Mbps)."""
    if bytes_per_sec <= 0:
        return "0.00 B/s (0.00 Mbps)"
    bits_per_sec = bytes_per_sec * 8.0
    mbps = bits_per_sec / 1_000_000.0
    return f"{format_bytes(bytes_per_sec)}/s ({mbps:.2f} Mbps)"


# =====================================================================
# Core Monitoring Engine
# =====================================================================

class InterfaceMonitor:
    """
    Core engine for inspecting interfaces, gathering counters, and
    calculating real-time bandwidth and error metrics.
    """

    def __init__(self):
        self._previous_snapshots: Dict[str, InterfaceSnapshot] = {}
        self._local_ips_cache: Set[str] = set()
        self._last_local_ips_refresh: float = 0.0

    @staticmethod
    def classify_media_type(iface_name: str) -> str:
        """
        Determine interface media type (ethernet, wifi, loopback, virtual)
        using Linux sysfs, interface characteristics, and naming conventions.
        """
        name_lower = iface_name.lower()

        # Loopback check (e.g. lo, lo0, loopback)
        if name_lower == 'lo' or (name_lower.startswith('lo') and name_lower[2:].isdigit()) or 'loopback' in name_lower:
            return 'loopback'

        # Linux sysfs wireless check
        sysfs_wireless = f"/sys/class/net/{iface_name}/wireless"
        sysfs_phy80211 = f"/sys/class/net/{iface_name}/phy80211"
        if os.path.exists(sysfs_wireless) or os.path.exists(sysfs_phy80211):
            return 'wifi'

        # Virtual / container / VPN interfaces
        virtual_prefixes = ('docker', 'veth', 'br-', 'virbr', 'tun', 'tap', 'wg', 'tailscale', 'cni')
        if any(name_lower.startswith(prefix) for prefix in virtual_prefixes):
            return 'virtual'

        # Wi-Fi name heuristics (wlan, wl, wifi)
        if name_lower.startswith(('wl', 'wifi')) or 'wlan' in name_lower or 'wi-fi' in name_lower:
            return 'wifi'

        # Ethernet name heuristics (eno, eth, enp, ens, ethernet)
        if name_lower.startswith(('en', 'eth')) or 'ethernet' in name_lower:
            return 'ethernet'

        # Linux sysfs device type check
        sysfs_type = f"/sys/class/net/{iface_name}/type"
        if os.path.exists(sysfs_type):
            try:
                with open(sysfs_type, 'r') as f:
                    dev_type = int(f.read().strip())
                    if dev_type == 1:   # ARPHRD_ETHER
                        return 'ethernet'
                    elif dev_type == 772: # ARPHRD_LOOPBACK
                        return 'loopback'
                    elif dev_type == 801: # ARPHRD_IEEE80211
                        return 'wifi'
            except Exception:
                pass

        return 'unknown'

    @staticmethod
    def get_default_gateways() -> Dict[str, str]:
        """
        Discover default gateways associated with interfaces.
        Returns a mapping of {interface_name: gateway_ip}.
        """
        gateways: Dict[str, str] = {}

        # 1. Linux /proc/net/route check (fast, no subprocess)
        if sys.platform.startswith('linux') and os.path.exists('/proc/net/route'):
            try:
                with open('/proc/net/route', 'r') as f:
                    lines = f.readlines()
                    for line in lines[1:]:
                        fields = line.strip().split()
                        if len(fields) >= 3:
                            iface, dest, gw = fields[0], fields[1], fields[2]
                            # Destination '00000000' indicates default route
                            if dest == '00000000' and gw != '00000000':
                                try:
                                    gw_ip = socket.inet_ntoa(struct.pack('<L', int(gw, 16)))
                                    gateways[iface] = gw_ip
                                except Exception:
                                    pass
                if gateways:
                    return gateways
            except Exception:
                pass

        # 2. Cross-platform fallback via socket routing probe
        # Note: doesn't send actual packets; connects a UDP socket to inspect kernel route
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('1.1.1.1', 80))
            local_ip = s.getsockname()[0]
            s.close()
            # Find which interface owns this local_ip
            for iface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address == local_ip:
                        gateways[iface] = "active_default_route"
                        break
        except Exception:
            pass

        return gateways

    def get_local_ip_addresses(self, force_refresh: bool = False) -> Set[str]:
        """
        Returns all IP addresses assigned to this host.
        Used to distinguish host traffic from external network traffic.
        """
        now = time.time()
        if force_refresh or (now - self._last_local_ips_refresh > 10.0) or not self._local_ips_cache:
            ips = {"127.0.0.1", "::1"}
            for _, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family in (socket.AF_INET, socket.AF_INET6):
                        # Strip zone index from IPv6 if present
                        ip = addr.address.split('%')[0]
                        ips.add(ip)
            self._local_ips_cache = ips
            self._last_local_ips_refresh = now
        return self._local_ips_cache

    def calculate_rate(
        self,
        current: InterfaceSnapshot,
        previous: Optional[InterfaceSnapshot]
    ) -> BandwidthRate:
        """
        Calculate upload/download throughput and packet rate between two snapshots.
        Handles counter wrapping or interface resets safely.
        """
        if not previous:
            return BandwidthRate()

        dt = current.timestamp - previous.timestamp
        if dt <= 0.0:
            return BandwidthRate()

        delta_bytes_sent = max(0, current.bytes_sent - previous.bytes_sent)
        delta_bytes_recv = max(0, current.bytes_recv - previous.bytes_recv)
        delta_pkts_sent = max(0, current.packets_sent - previous.packets_sent)
        delta_pkts_recv = max(0, current.packets_recv - previous.packets_recv)

        bytes_sent_per_sec = delta_bytes_sent / dt
        bytes_recv_per_sec = delta_bytes_recv / dt
        pkts_sent_per_sec = delta_pkts_sent / dt
        pkts_recv_per_sec = delta_pkts_recv / dt

        upload_mbps = (bytes_sent_per_sec * 8.0) / 1_000_000.0
        download_mbps = (bytes_recv_per_sec * 8.0) / 1_000_000.0

        return BandwidthRate(
            bytes_sent_per_sec=bytes_sent_per_sec,
            bytes_recv_per_sec=bytes_recv_per_sec,
            packets_sent_per_sec=pkts_sent_per_sec,
            packets_recv_per_sec=pkts_recv_per_sec,
            upload_mbps=upload_mbps,
            download_mbps=download_mbps,
            duration_sec=dt
        )

    def snapshot_interface(
        self,
        iface_name: str,
        addrs: List[Any],
        stats: Optional[Any],
        io_counters: Optional[Any],
        default_gateways: Dict[str, str],
        timestamp: Optional[float] = None
    ) -> InterfaceSnapshot:
        """Create an InterfaceSnapshot from collected raw metrics."""
        ts = timestamp or time.time()
        media_type = self.classify_media_type(iface_name)

        # Status and speed
        is_up = stats.isup if stats else False
        status = "UP" if is_up else "DOWN"
        speed = stats.speed if stats else 0
        mtu = stats.mtu if stats else 1500

        # Address decomposition
        parsed_addresses: List[AddressInfo] = []
        mac_address: Optional[str] = None
        ipv4_addrs: List[str] = []
        ipv6_addrs: List[str] = []

        for addr in addrs:
            if addr.family == socket.AF_INET:
                ipv4_addrs.append(addr.address)
                parsed_addresses.append(AddressInfo(
                    family="IPv4",
                    address=addr.address,
                    netmask=addr.netmask,
                    broadcast=addr.broadcast
                ))
            elif addr.family == socket.AF_INET6:
                clean_ip = addr.address.split('%')[0]
                ipv6_addrs.append(clean_ip)
                parsed_addresses.append(AddressInfo(
                    family="IPv6",
                    address=clean_ip,
                    netmask=addr.netmask,
                    broadcast=addr.broadcast
                ))
            elif hasattr(psutil, 'AF_LINK') and addr.family == psutil.AF_LINK:
                mac_address = addr.address
                parsed_addresses.append(AddressInfo(
                    family="MAC",
                    address=addr.address,
                    netmask=addr.netmask,
                    broadcast=addr.broadcast
                ))

        # Gateway presence
        gw = default_gateways.get(iface_name)

        # I/O counters
        bytes_sent = io_counters.bytes_sent if io_counters else 0
        bytes_recv = io_counters.bytes_recv if io_counters else 0
        pkts_sent = io_counters.packets_sent if io_counters else 0
        pkts_recv = io_counters.packets_recv if io_counters else 0
        errin = io_counters.errin if io_counters else 0
        errout = io_counters.errout if io_counters else 0
        dropin = io_counters.dropin if io_counters else 0
        dropout = io_counters.dropout if io_counters else 0

        snapshot = InterfaceSnapshot(
            name=iface_name,
            media_type=media_type,
            status=status,
            is_up=is_up,
            speed_mbps=speed,
            mtu=mtu,
            mac_address=mac_address,
            ipv4_addresses=ipv4_addrs,
            ipv6_addresses=ipv6_addrs,
            addresses=parsed_addresses,
            default_gateway=gw,
            has_default_gateway=bool(gw),
            bytes_sent=bytes_sent,
            bytes_recv=bytes_recv,
            packets_sent=pkts_sent,
            packets_recv=pkts_recv,
            errin=errin,
            errout=errout,
            dropin=dropin,
            dropout=dropout,
            timestamp=ts
        )

        # Compute rate if we have a previous sample
        prev = self._previous_snapshots.get(iface_name)
        if prev:
            snapshot.rate = self.calculate_rate(snapshot, prev)
        else:
            snapshot.rate = BandwidthRate()

        return snapshot

    def get_all_interfaces(self) -> Dict[str, InterfaceSnapshot]:
        """
        Poll system for all network interfaces and return snapshot mapping.
        Updates internal history for rate calculations.
        """
        all_addrs = psutil.net_if_addrs()
        all_stats = psutil.net_if_stats()
        all_io = psutil.net_io_counters(pernic=True)
        default_gateways = self.get_default_gateways()
        now = time.time()

        snapshots: Dict[str, InterfaceSnapshot] = {}

        for iface_name, addrs in all_addrs.items():
            stats = all_stats.get(iface_name)
            io_cnt = all_io.get(iface_name)
            snap = self.snapshot_interface(
                iface_name=iface_name,
                addrs=addrs,
                stats=stats,
                io_counters=io_cnt,
                default_gateways=default_gateways,
                timestamp=now
            )
            snapshots[iface_name] = snap

        # Update cache for the next calculation
        self._previous_snapshots = snapshots
        return snapshots

    def compare_ethernet_and_wifi(
        self,
        eth_pref: Optional[str] = None,
        wifi_pref: Optional[str] = None
    ) -> InterfaceComparison:
        """
        Find primary Ethernet and Wi-Fi interfaces and produce a comparative assessment.
        """
        snapshots = self.get_all_interfaces()

        eth_snap: Optional[InterfaceSnapshot] = None
        wifi_snap: Optional[InterfaceSnapshot] = None

        # Resolve Ethernet interface
        if eth_pref and eth_pref in snapshots:
            eth_snap = snapshots[eth_pref]
        else:
            # Pick first ethernet interface
            for snap in snapshots.values():
                if snap.media_type == 'ethernet':
                    eth_snap = snap
                    break

        # Resolve Wi-Fi interface
        if wifi_pref and wifi_pref in snapshots:
            wifi_snap = snapshots[wifi_pref]
        else:
            # Pick first wifi interface
            for snap in snapshots.values():
                if snap.media_type == 'wifi':
                    wifi_snap = snap
                    break

        notes: List[str] = []
        active_primary: Optional[str] = None

        if eth_snap and eth_snap.is_up and eth_snap.has_default_gateway:
            active_primary = eth_snap.name
            notes.append(f"Primary active route is through Ethernet interface '{eth_snap.name}'.")
        elif wifi_snap and wifi_snap.is_up and wifi_snap.has_default_gateway:
            active_primary = wifi_snap.name
            notes.append(f"Primary active route is through Wi-Fi interface '{wifi_snap.name}'.")
        elif eth_snap and eth_snap.is_up:
            active_primary = eth_snap.name
            notes.append(f"Ethernet '{eth_snap.name}' is UP (no default route flagged).")
        elif wifi_snap and wifi_snap.is_up:
            active_primary = wifi_snap.name
            notes.append(f"Wi-Fi '{wifi_snap.name}' is UP (no default route flagged).")
        else:
            notes.append("Neither primary Ethernet nor Wi-Fi interface is currently UP.")

        if eth_snap and not eth_snap.is_up:
            notes.append(f"Ethernet interface '{eth_snap.name}' is DOWN / unplugged.")
        if wifi_snap and not wifi_snap.is_up:
            notes.append(f"Wi-Fi interface '{wifi_snap.name}' is DOWN or disconnected.")

        if eth_snap and wifi_snap and eth_snap.is_up and wifi_snap.is_up:
            notes.append("Both Ethernet and Wi-Fi are connected simultaneously (dual-homed configuration).")

        return InterfaceComparison(
            ethernet=eth_snap,
            wifi=wifi_snap,
            active_primary=active_primary,
            notes=notes
        )


# =====================================================================
# CLI Runner and Demonstration
# =====================================================================

def render_interfaces_cli(monitor: InterfaceMonitor, compare_only: bool = False):
    """Render a clean CLI overview of interfaces and comparison."""
    try:
        from tabulate import tabulate
    except ImportError:
        tabulate = None

    interfaces = monitor.get_all_interfaces()
    comparison = monitor.compare_ethernet_and_wifi()

    print("\n" + "=" * 80)
    print("  RTNIS - Real-Time Network Intelligence System (Phase 1: Interface Inspection)")
    print("=" * 80)

    # 1. Summary Table
    rows = []
    for name, snap in sorted(interfaces.items()):
        status_color = snap.status
        ipv4_str = ", ".join(snap.ipv4_addresses) if snap.ipv4_addresses else "-"
        rate_str = f"↓ {snap.rate.download_formatted}\n↑ {snap.rate.upload_formatted}" if snap.rate else "-"
        totals = f"↓ {format_bytes(snap.bytes_recv)}\n↑ {format_bytes(snap.bytes_sent)}"
        gw_str = f"{snap.default_gateway} (Default)" if snap.has_default_gateway else (snap.default_gateway or "-")
        drops = f"In: {snap.dropin} | Out: {snap.dropout}"

        rows.append([
            name,
            snap.media_type.upper(),
            status_color,
            ipv4_str,
            gw_str,
            rate_str,
            totals,
            drops
        ])

    headers = [
        "Interface", "Type", "Status", "IPv4 Address",
        "Gateway", "Current Rate", "Total Bytes", "Packet Drops"
    ]

    if tabulate:
        print(tabulate(rows, headers=headers, tablefmt="fancy_grid"))
    else:
        for r in rows:
            print(f"[{r[0]}] Type={r[1]} Status={r[2]} IP={r[3]} GW={r[4]} Rate={r[5]} Drops={r[7]}")

    # 2. Ethernet vs Wi-Fi Comparison
    print("\n--- Ethernet vs. Wi-Fi Comparison ---")
    eth = comparison.ethernet
    wifi = comparison.wifi

    print(f"• Active Gateway Interface : {comparison.active_primary or 'None'}")
    if eth:
        print(f"• Ethernet ({eth.name}) : Status={eth.status} | IP={eth.ipv4_addresses or 'None'} | MAC={eth.mac_address}")
    else:
        print("• Ethernet : Not detected on system")

    if wifi:
        print(f"• Wi-Fi ({wifi.name})    : Status={wifi.status} | IP={wifi.ipv4_addresses or 'None'} | MAC={wifi.mac_address}")
    else:
        print("• Wi-Fi    : Not detected on system")

    print("\nNotes / Assessment:")
    for note in comparison.notes:
        print(f"  → {note}")

    # 3. Network Architecture & Visibility Note
    print("\n--- Network Visibility & Scope Notice ---")
    print("  [INFO] Host-bound Monitoring:")
    print("  Local IP catalog: " + ", ".join(sorted(list(monitor.get_local_ip_addresses()))[:6]) + "...")
    print("  Note: Standard Ethernet and Wi-Fi adapters operate in host-filtered mode.")
    print("  They observe unicast packets to/from this machine, and local broadcasts/multicasts.")
    print("  Traffic between other hosts on the same switch or WPA2/3 network is not observable")
    print("  without switch port mirroring (SPAN) or promiscuous RF monitor mode.")
    print("=" * 80 + "\n")


def main():
    """CLI Entry point for Phase 1 inspection."""
    import argparse
    parser = argparse.ArgumentParser(description="RTNIS Phase 1 - Network Interface Inspector")
    parser.add_argument("--watch", "-w", action="store_true", help="Continuously monitor and update stats every second")
    parser.add_argument("--interval", "-i", type=float, default=1.0, help="Sampling interval in seconds (default: 1.0)")
    parser.add_argument("--json", "-j", action="store_true", help="Output JSON snapshot instead of tables")
    args = parser.parse_args()

    monitor = InterfaceMonitor()

    # Initial snapshot to seed rate baseline
    monitor.get_all_interfaces()

    if args.json:
        import json
        time.sleep(0.1)
        data = {
            "interfaces": {k: v.to_dict() for k, v in monitor.get_all_interfaces().items()},
            "comparison": monitor.compare_ethernet_and_wifi().to_dict(),
            "local_ips": list(monitor.get_local_ip_addresses())
        }
        print(json.dumps(data, indent=2))
        return

    if args.watch:
        print(f"Starting continuous interface monitoring (interval: {args.interval}s). Press Ctrl+C to exit.")
        try:
            while True:
                time.sleep(args.interval)
                # Clear terminal screen cleanly
                os.system('clear' if os.name == 'posix' else 'cls')
                render_interfaces_cli(monitor)
        except KeyboardInterrupt:
            print("\nMonitoring stopped by user.")
    else:
        # Sample for 1 interval to show real-time rate
        time.sleep(args.interval)
        render_interfaces_cli(monitor)


if __name__ == "__main__":
    main()
