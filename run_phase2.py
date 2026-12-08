#!/usr/bin/env python3
"""
RTNIS - Phase 2 Runner
Command-line runner for packet metadata capture, protocol identification,
and real-time bidirectional flow aggregation.
"""

from __future__ import annotations

import os
import sys
import time
import argparse
from pathlib import Path

# Ensure project root is in sys.path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from tabulate import tabulate
except ImportError:
    tabulate = None

from core.interfaces import InterfaceMonitor, format_bytes
from core.flows import FlowTracker, PROTOCOL_ROLES
from core.capture import PacketCaptureController


def render_protocol_encyclopedia():
    """Print educational protocol encyclopedia explaining each protocol's network role."""
    print("\n" + "=" * 90)
    print("  RTNIS Protocol Encyclopedia: Understanding Network Protocols & Their Roles")
    print("=" * 90)

    rows = []
    for proto_key, info in PROTOCOL_ROLES.items():
        rows.append([
            info["name"],
            info["layer"],
            info["role"]
        ])

    if tabulate:
        print(tabulate(rows, headers=["Protocol", "OSI Layer", "Network Role & Security Context"], tablefmt="fancy_grid"))
    else:
        for r in rows:
            print(f"[{r[0]}] ({r[1]})\n  → {r[2]}\n")

    print("=" * 90)
    print("  Note on Encryption: RTNIS respects user privacy. Payload inspection is restricted")
    print("  to unencrypted handshake headers (e.g., TLS SNI). Payloads are never decrypted or stored.")
    print("=" * 90 + "\n")


def render_phase2_dashboard(
    tracker: FlowTracker,
    controller: PacketCaptureController,
    interface: str,
    elapsed_sec: float
):
    """Render live flow table and protocol distribution."""
    flows = tracker.get_active_flows(limit=15)
    dist = tracker.get_protocol_distribution()
    recent_pkts = tracker.get_recent_packets(limit=8)

    print("\n" + "=" * 95)
    print(f"  RTNIS - Real-Time Flow & Protocol Intelligence (Phase 2)")
    print(f"  Mode: [{controller.mode}] | Interface: {interface} | Running: {elapsed_sec:.1f}s | Total Pkts: {dist['total_packets']:,}")
    print("=" * 95)

    # 1. Protocol Distribution
    proto_rows = []
    for proto, data in sorted(dist["protocols"].items(), key=lambda x: x[1]["packet_count"], reverse=True):
        proto_rows.append([
            proto,
            f"{data['packet_count']:,}",
            f"{data['packet_pct']:.1f}%",
            format_bytes(data['byte_count']),
            f"{data['byte_pct']:.1f}%"
        ])

    if proto_rows:
        print("\n--- Protocol Distribution ---")
        if tabulate:
            print(tabulate(proto_rows, headers=["Protocol", "Packets", "Packet %", "Volume", "Volume %"], tablefmt="simple"))
        else:
            for r in proto_rows:
                print(f"  {r[0]:<12}: {r[1]:>8} pkts ({r[2]:>6}) | {r[3]:>10} ({r[4]:>6})")

    # 2. Active Flows Table
    flow_rows = []
    for f in flows:
        endpoints = f"{f.src_ip}:{f.src_port or 0} ↔ {f.dst_ip}:{f.dst_port or 0}"
        volume = f"{f.total_packets} pkts ({format_bytes(f.total_bytes)})"
        info = f.tls_sni or f.dns_query or (",".join(f.tcp_flags_observed) if f.tcp_flags_observed else "-")
        flow_rows.append([
            f.protocol,
            endpoints,
            f.state,
            volume,
            f"{f.duration_sec:.1f}s",
            info
        ])

    print(f"\n--- Active Network Flows ({len(flows)} displayed) ---")
    if flow_rows:
        if tabulate:
            print(tabulate(flow_rows, headers=["Protocol", "Endpoints", "State", "Traffic Volume", "Duration", "Metadata (SNI/DNS/Flags)"], tablefmt="fancy_grid"))
        else:
            for r in flow_rows:
                print(f"  [{r[0]}] {r[1]} | State={r[2]} | Vol={r[3]} | Info={r[5]}")
    else:
        print("  (Awaiting network packets...)")

    # 3. Live Packet Metadata Feed
    print(f"\n--- Recent Observed Packets (Last {len(recent_pkts)}) ---")
    for p in recent_pkts:
        src = f"{p.src_ip}:{p.src_port}" if p.src_port else (p.src_ip or "L2")
        dst = f"{p.dst_ip}:{p.dst_port}" if p.dst_port else (p.dst_ip or "L2")
        locality = "[LOCAL]" if p.is_local_src or p.is_local_dst else "[REMOTE]"
        print(f"  {locality:<8} {p.protocol:<10} {src} -> {dst} ({p.length}B) : {p.summary_info}")

    print("=" * 95)


def main():
    parser = argparse.ArgumentParser(description="RTNIS Phase 2 - Protocol & Flow Analyzer")
    parser.add_argument("--interface", "-i", type=str, default=None, help="Interface to capture on (default: auto-detected active)")
    parser.add_argument("--simulate", "-s", action="store_true", help="Force synthetic traffic generator mode")
    parser.add_argument("--explain", "-e", action="store_true", help="Display educational protocol encyclopedia and exit")
    parser.add_argument("--anomaly", "-a", choices=["syn_scan", "dns_flood", "watchlist"], help="Inject a synthetic anomaly test")
    parser.add_argument("--duration", "-d", type=float, default=None, help="Duration in seconds to run (default: infinite)")
    parser.add_argument("--interval", type=float, default=1.0, help="Refresh interval in seconds (default: 1.0)")
    parser.add_argument("--json", action="store_true", help="Output JSON snapshot of flows and exit")
    args = parser.parse_args()

    if args.explain:
        render_protocol_encyclopedia()
        return

    # Determine primary interface & local IPs
    monitor = InterfaceMonitor()
    comp = monitor.compare_ethernet_and_wifi()
    target_iface = args.interface or comp.active_primary or "wlan0"
    local_ips = monitor.get_local_ip_addresses()

    tracker = FlowTracker(local_ips=local_ips)
    controller = PacketCaptureController(tracker, interface=target_iface)

    # Decide capture mode
    if args.simulate:
        controller.start_simulation()
    else:
        success = controller.start_live(target_iface)
        if not success:
            print("\n" + "!" * 80)
            print("  [ERROR] Cannot capture real network packets on interface without raw socket privileges.")
            print(f"  {controller.error_message}")
            print("  To use synthetic traffic instead, pass the --simulate flag.")
            print("!" * 80 + "\n")
            sys.exit(1)

    # Optional one-shot anomaly injection
    if args.anomaly:
        injected = controller.inject_synthetic_anomaly(args.anomaly)
        print(f"Injected {injected} anomaly packets of type '{args.anomaly}'.")

    start_time = time.time()

    if args.json:
        time.sleep(args.interval)
        import json
        out = {
            "mode": controller.mode,
            "interface": target_iface,
            "distribution": tracker.get_protocol_distribution(),
            "flows": [f.to_dict() for f in tracker.get_active_flows(limit=50)],
            "recent_packets": [p.to_dict() for p in tracker.get_recent_packets(limit=25)]
        }
        print(json.dumps(out, indent=2))
        controller.stop()
        return

    print(f"Starting RTNIS Protocol & Flow Analysis on '{target_iface}' (Press Ctrl+C to exit)...")
    try:
        while True:
            time.sleep(args.interval)
            elapsed = time.time() - start_time
            if not args.simulate and controller.mode == "STOPPED":
                break
            os.system('clear' if os.name == 'posix' else 'cls')
            render_phase2_dashboard(tracker, controller, target_iface, elapsed)
            if args.duration and elapsed >= args.duration:
                break
    except KeyboardInterrupt:
        print("\nStopping capture...")
    finally:
        controller.stop()


if __name__ == "__main__":
    main()
