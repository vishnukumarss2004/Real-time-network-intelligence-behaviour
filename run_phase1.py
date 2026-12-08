#!/usr/bin/env python3
"""
RTNIS - Phase 1 Runner
Command-line runner for inspecting available interfaces, measuring real-time bandwidth,
and comparing Ethernet vs. Wi-Fi connections.
"""

import sys
from pathlib import Path

# Ensure project root is in python path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.interfaces import main

if __name__ == "__main__":
    main()
