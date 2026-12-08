#!/usr/bin/env python3
"""
RTNIS - Phase 4 Runner
Command-line runner for Security Anomaly Detection, Multi-Tier Alerting (LOW/MED/HIGH),
Evidence Display, and Anomaly Injection.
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
from core.flows import FlowTracker
from core.capture import PacketCaptureController
from core.detector import AnomalyDetector, AlertSeverity
from config import DEFAULT_CONFIG


def render_security_dashboard(
    detector: AnomalyDetector,
    tracker: FlowTracker,
    controller: PacketCaptureController,
    interface: str,
    elapsed_sec: float
):
    """Render a clean, formatted terminal dashboard of security alerts and anomalies."""
    alerts = detector.get_recent_alerts(limit=10)
    counts = detector.get_severity_counts()
    dist = tracker.get_protocol_distribution()

    print("\n" + "=" * 95)
    print("  RTNIS - Real-Time Security Intelligence & Anomaly Detection (Phase 4)")
    print(f"  Mode: [{controller.mode}] | Interface: {interface} | Running: {elapsed_sec:.1f}s | Packets Analyzed: {dist['total_packets']:,}")
    print("=" * 95)

    # 1. Severity Summary Cards
    print("\n--- Security Alert Severity Breakdown ---")
    summary_row = [
        f"HIGH (Critical): {counts.get('HIGH', 0)}",
        f"MEDIUM (Notable): {counts.get('MEDIUM', 0)}",
        f"LOW (Indicator): {counts.get('LOW', 0)}",
        f"TOTAL ALERTS: {counts.get('TOTAL', 0)}"
    ]
    if tabulate:
        print(tabulate([summary_row], headers=["HIGH Severity", "MEDIUM Severity", "LOW Severity", "Total Alerts"], tablefmt="fancy_grid"))
    else:
        print(" | ".join(summary_row))

    # 2. Security Alerts Table
    print(f"\n--- Recent Security Alerts ({len(alerts)} displayed) ---")
    if alerts:
        table_rows = []
        for a in alerts:
            endpoints = f"{a.src_ip or 'Local'} -> {a.dst_ip or 'Local'}"
            if a.dst_port:
                endpoints += f":{a.dst_port}"

            sev_badge = f"[{a.severity.value}]"
            time_str = time.strftime("%H:%M:%S", time.localtime(a.timestamp))

            table_rows.append([
                time_str,
                sev_badge,
                a.rule_name,
                a.protocol,
                endpoints,
                a.reason
            ])

        if tabulate:
            print(tabulate(table_rows, headers=["Time", "Severity", "Rule Name", "Proto", "Endpoints", "Detection Reason"], tablefmt="fancy_grid"))
        else:
            for r in table_rows:
                print(f"[{r[0]}] {r[1]} {r[2]} ({r[3]}) {r[4]} - {r[5]}")

        # 3. Detailed Forensic Evidence & Action Guide
        print("\n--- Forensics & Actionable Recommendations (Most Recent Alert) ---")
        latest = alerts[0]
        print(f"• Alert ID     : {latest.alert_id} ({latest.rule_name})")
        print(f"• Severity     : {latest.severity.value}")
        print(f"• Reason       : {latest.reason}")
        print(f"• Evidence     : {latest.evidence}")
        print(f"• Next Action  : {latest.recommended_action}")
    else:
        print("  ✓ No security anomalies detected. Traffic patterns are within nominal baselines.")

    # 4. Interactive Simulation Help
    print("\n--- Anomaly Simulation Testing ---")
    print("  You can test detection rules live by injecting simulated anomalies:")
    print("    python run_phase4.py --simulate --anomaly syn_scan    (Triggers HIGH alert: Port Scan)")
    print("    python run_phase4.py --simulate --anomaly watchlist   (Triggers HIGH alert: Watchlist IP)")
    print("    python run_phase4.py --simulate --anomaly dns_flood   (Triggers LOW alert: DNS Surge)")
    print("=" * 95 + "\n")


def main():
    parser = argparse.ArgumentParser(description="RTNIS Phase 4 - Security Anomaly Detector")
    parser.add_argument("--interface", "-i", type=str, default=None, help="Interface to monitor")
    parser.add_argument("--simulate", "-s", action="store_true", help="Force synthetic traffic generator mode")
    parser.add_argument("--anomaly", "-a", choices=["syn_scan", "dns_flood", "watchlist"], help="Inject synthetic anomaly batch")
    parser.add_argument("--duration", "-d", type=float, default=None, help="Duration in seconds to run")
    parser.add_argument("--interval", type=float, default=1.0, help="Refresh interval in seconds (default: 1.0)")
    parser.add_argument("--json", action="store_true", help="Output JSON snapshot of alerts and exit")
    args = parser.parse_args()

    monitor = InterfaceMonitor()
    comp = monitor.compare_ethernet_and_wifi()
    target_iface = args.interface or comp.active_primary or "wlan0"
    local_ips = monitor.get_local_ip_addresses()

    tracker = FlowTracker(local_ips=local_ips)
    detector = AnomalyDetector(config=DEFAULT_CONFIG)

    # Hook detector into flow tracker packet processing
    orig_process = tracker.process_packet

    def _inspect_and_process(packet, iface):
        meta = orig_process(packet, iface)
        if meta:
            detector.inspect_packet(meta)
        return meta

    tracker.process_packet = _inspect_and_process

    controller = PacketCaptureController(tracker, interface=target_iface)

    # Start capture or simulation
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

    # Inject anomaly if requested
    if args.anomaly:
        injected = controller.inject_synthetic_anomaly(args.anomaly)
        print(f"Injected {injected} anomaly packets of type '{args.anomaly}'.")

    start_time = time.time()

    if args.json:
        time.sleep(args.interval)
        import json
        out = {
            "severity_counts": detector.get_severity_counts(),
            "recent_alerts": [a.to_dict() for a in detector.get_recent_alerts(limit=50)]
        }
        print(json.dumps(out, indent=2))
        controller.stop()
        return

    print(f"Starting RTNIS Security Anomaly Detection on '{target_iface}' (Press Ctrl+C to exit)...")
    try:
        while True:
            time.sleep(args.interval)
            elapsed = time.time() - start_time
            os.system('clear' if os.name == 'posix' else 'cls')
            render_security_dashboard(detector, tracker, controller, target_iface, elapsed)
            if args.duration and elapsed >= args.duration:
                break
    except KeyboardInterrupt:
        print("\nStopping detector...")
    finally:
        controller.stop()


if __name__ == "__main__":
    main()
