#!/usr/bin/env python3
"""
RTNIS - Phase 5 Web Dashboard Runner
Launches the Flask + Flask-SocketIO live dashboard on http://127.0.0.1:5000.
"""

from __future__ import annotations

import sys
import argparse
from pathlib import Path

# Ensure project root is in sys.path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from web.app import create_app
from config import DEFAULT_CONFIG


def main():
    parser = argparse.ArgumentParser(description="RTNIS Phase 5 - Real-Time Web Dashboard")
    parser.add_argument("--host", default=DEFAULT_CONFIG.dashboard_host, help="Host address to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_CONFIG.dashboard_port, help="Port to listen on (default: 5000)")
    parser.add_argument("--simulate", "-s", action="store_true", help="Force synthetic traffic generator mode instead of real network")
    parser.add_argument("--interface", "-i", type=str, default=None, help="Target interface (default: active auto-detected)")
    args = parser.parse_args()

    simulate = args.simulate

    print("\n" + "=" * 80)
    print("  RTNIS - Real-Time Network Intelligence System (Phase 5 Dashboard)")
    print("=" * 80)
    print(f"• Dashboard URL   : http://{args.host}:{args.port}")
    print(f"• Mode            : {'SIMULATED' if simulate else 'REAL NETWORK (Live Ethernet/Wi-Fi)'}")
    print("• Press Ctrl+C in this terminal to shut down the server.")
    print("=" * 80 + "\n")

    app, socketio, context = create_app(
        config=DEFAULT_CONFIG,
        simulate_capture=simulate,
        target_interface=args.interface
    )

    # Log capture status
    controller = context["controller"]
    if controller.mode == "LIVE":
        print("[RTNIS] ✓ Live packet capture successfully bound to real physical interface!")
    elif not simulate:
        print("[RTNIS] ! Live raw-packet capture is unprivileged for this user account.")
        print("[RTNIS] ! Real physical interface monitoring (wlan0/eno1, throughput, latency, quality) is ACTIVE.")
        print(f"[RTNIS] ! To enable deep raw packet capture from your network, run with:\n        sudo {sys.executable} run_phase5.py\n")

    print(f"[RTNIS] Web server starting on http://{args.host}:{args.port}")
    try:
        socketio.run(app, host=args.host, port=args.port, debug=False, use_reloader=False)
    except KeyboardInterrupt:
        print("\n[RTNIS] Server stopped by user.")
    finally:
        context["controller"].stop()


if __name__ == "__main__":
    main()
