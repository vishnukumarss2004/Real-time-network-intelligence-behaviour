#!/usr/bin/env python3
"""
RTNIS - Phase 3 Runner
Command-line runner for Connection Quality Assessment, Latency/Jitter Probing,
Packet Loss Tracking, and Overall Network Health Evaluation.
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

from core.interfaces import InterfaceMonitor
from core.health import HealthEvaluator, HealthStatus, run_controlled_download_test
from config import DEFAULT_CONFIG


def render_health_dashboard(evaluator: HealthEvaluator, monitor: InterfaceMonitor):
    """Render a clean, formatted terminal dashboard of interface health assessments."""
    snapshots = monitor.get_all_interfaces()
    evaluations = {}

    for iface_name, snap in sorted(snapshots.items()):
        evaluations[iface_name] = evaluator.evaluate_interface(snap)

    print("\n" + "=" * 92)
    print("  RTNIS - Real-Time Network Health & Quality Assessment (Phase 3)")
    print("=" * 92)

    table_rows = []
    for name, health in sorted(evaluations.items()):
        snap = snapshots.get(name)
        media_type = snap.media_type.upper() if snap else "UNKNOWN"

        lat_str = f"{health.latency_ms:.1f} ms" if health.latency_ms is not None else "-"
        jit_str = f"{health.jitter_ms:.1f} ms" if health.jitter_ms is not None else "-"
        loss_str = f"{health.packet_loss_pct:.1f}%"
        speed_str = f"↓ {health.download_formatted}\n↑ {health.upload_formatted}"
        drops_str = f"In: {health.drop_count_in} | Out: {health.drop_count_out}"

        table_rows.append([
            name,
            media_type,
            health.status.value,
            f"{health.stability_score:.1f}%",
            lat_str,
            jit_str,
            loss_str,
            speed_str,
            drops_str
        ])

    headers = [
        "Interface", "Type", "Health Rating", "Stability",
        "Latency", "Jitter", "Packet Loss", "Throughput", "Drops"
    ]

    if tabulate:
        print(tabulate(table_rows, headers=headers, tablefmt="fancy_grid"))
    else:
        for r in table_rows:
            print(f"[{r[0]}] Type={r[1]} Status={r[2]} Stability={r[3]} Lat={r[4]} Loss={r[6]} Drops={r[8]}")

    # Detailed Explainable Health Diagnosis
    print("\n--- Diagnostic Findings & Health Assessment ---")
    for name, health in sorted(evaluations.items()):
        status_marker = "[OK]" if health.status == HealthStatus.GOOD else ("[WARN]" if health.status == HealthStatus.FAIR else "[ALERT]")
        print(f"\n• {name} ({health.status.value}) {status_marker}:")
        for reason in health.reasons:
            print(f"    → {reason}")

    # Educational Note on Bandwidth vs Throughput
    print("\n--- Network Performance & Bandwidth Notice ---")
    print("  [NOTE] Measured Throughput vs. Advertised Speed:")
    print("  The throughput displayed above measures current active network consumption.")
    print("  When the computer is idle, throughput is near 0.00 Mbps even on Gigabit plans.")
    print("  To test maximum achievable download speed safely, run with the '--speedtest' flag.")
    print("=" * 92 + "\n")


def main():
    parser = argparse.ArgumentParser(description="RTNIS Phase 3 - Network Health & Quality Assessment")
    parser.add_argument("--watch", "-w", action="store_true", help="Continuously monitor and evaluate network health")
    parser.add_argument("--interval", "-i", type=float, default=2.0, help="Evaluation interval in seconds (default: 2.0)")
    parser.add_argument("--speedtest", "-s", action="store_true", help="Run optional, controlled 5MB download benchmark")
    parser.add_argument("--json", action="store_true", help="Output JSON snapshot of health evaluations and exit")
    args = parser.parse_args()

    if args.speedtest:
        print("\nInitiating optional controlled throughput test (non-saturating 5MB download)...")
        res = run_controlled_download_test()
        if res["success"]:
            print(f"✓ Controlled Test Completed in {res['duration_sec']}s")
            print(f"• Transferred: {res['bytes_transferred'] / (1024*1024):.2f} MB")
            print(f"• Achieved Throughput: {res['speed_formatted']}")
            print(f"• Note: {res['note']}\n")
        else:
            print(f"✗ Throughput test failed: {res.get('error')}\n")
        return

    monitor = InterfaceMonitor()
    evaluator = HealthEvaluator(config=DEFAULT_CONFIG)

    # Initial seed
    monitor.get_all_interfaces()

    if args.json:
        import json
        time.sleep(0.5)
        health_dict = {
            iface: h.to_dict()
            for iface, h in evaluator.evaluate_all(monitor).items()
        }
        print(json.dumps(health_dict, indent=2))
        return

    if args.watch:
        print(f"Starting continuous network health monitoring (interval: {args.interval}s). Press Ctrl+C to exit.")
        try:
            while True:
                time.sleep(args.interval)
                os.system('clear' if os.name == 'posix' else 'cls')
                render_health_dashboard(evaluator, monitor)
        except KeyboardInterrupt:
            print("\nMonitoring stopped by user.")
    else:
        time.sleep(1.0)
        render_health_dashboard(evaluator, monitor)


if __name__ == "__main__":
    main()
