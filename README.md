# Real-Time Network Intelligence System (RTNIS)

RTNIS is a lightweight, modular, and explainable network intelligence, cybersecurity monitoring, connection health assessment, and failover application built in Python.

## Architecture & Responsibilities

```
                                +-----------------------------------+
                                |      RTNIS Application Layer      |
                                +-----------------+-----------------+
                                                  |
       +------------------------------------------+------------------------------------------+
       |                                          |                                          |
+------v-----------------------------+ +----------v-----------------------+ +----------------v----------------------+
| 1. Network Intelligence            | | 2. Network Security              | | 3. Health & Verified Failover         |
| • Ethernet & Wi-Fi interface stats | | • Protocol & Flow Dissection     | | • RTT Latency, Jitter, Loss Tracking  |
| • Live Throughput (B/s, Mbps)      | | • Explainable Anomaly Detection  | | • Health Classification (GOOD/FAIR/..) |
| • Packet rates & drop counters     | | • LOW / MEDIUM / HIGH Alerts     | | • Safe Network Failover (nmcli / OS)  |
| • Local vs Remote host awareness   | | • Immediate Web & Desktop Alerts | | • Pre-flight connectivity testing     |
+------------------------------------+ +----------------------------------+ +---------------------------------------+
```

---

## Project Structure

```
rtnis/
├── config.py                 # Central configuration (thresholds, watchlists, sampling rates)
├── requirements.txt          # Python dependencies
├── run_phase1.py             # Phase 1 CLI executable runner
├── core/
│   ├── __init__.py
│   ├── interfaces.py         # Phase 1: Interface discovery, stats, rates, gateway, comparison
│   ├── capture.py            # Phase 2: Scapy packet sniffer & synthetic traffic generator
│   ├── flows.py              # Phase 2: Flow aggregator (5-tuple & protocol state tracking)
│   ├── health.py             # Phase 3: Latency, packet loss, and health rating
│   ├── detector.py           # Phase 4: Explainable anomaly detection (LOW/MED/HIGH)
│   ├── notifier.py           # Phase 5: Alert queue, deduplication, desktop alerts
│   ├── failover.py           # Phase 6 & 7: Safe, verified connection switcher
│   └── storage.py            # SQLite historical persistence
├── web/
│   ├── app.py                # Flask + Flask-SocketIO backend
│   ├── templates/            # HTML dashboard
│   └── static/               # CSS styles & Chart.js live charts
└── tests/
    ├── test_interfaces.py    # Phase 1 unit tests
    └── ...
```

---

## Phase 1: Network Interface Inspection & Statistics

Phase 1 provides immediate visibility into all host interfaces without requiring elevated privileges (`sudo` is not required for Phase 1).

### Monitored Metrics per Interface:
1. **Interface Name & Media Type:** Automatic classification of Ethernet (`eno1`), Wi-Fi (`wlan0`), Loopback (`lo`), and Virtual devices (`docker0`, `tailscale0`, etc.).
2. **Link Status:** Real-time carrier status (`UP` / `DOWN` / `DORMANT`).
3. **Hardware & Network Addresses:** MAC address, IPv4 addresses with subnet masks, and IPv6 addresses.
4. **Default Gateway:** Automatic detection of kernel routing table defaults (`/proc/net/route`).
5. **Real-time Bandwidth & Throughput:**
   - Upload & download speeds formatted in B/s, KB/s, and Mbps.
   - Packet rates ($\uparrow$ packets/sec, $\downarrow$ packets/sec).
6. **Cumulative Counters:** Total bytes sent/received and total packets transferred.
7. **Errors & Drops:** Kernel drop counters (`dropin`, `dropout`) and error counters (`errin`, `errout`).
8. **Ethernet vs. Wi-Fi Comparison:** Direct comparison identifying the primary route, link readiness, and dual-homing state.
9. **Local Host Scope Awareness:** Catalog of local host IP addresses to clearly distinguish host-bound traffic from transit or broadcast traffic.

---

## Setup & Execution Instructions

### 1. Prerequisites & Virtual Environment

From the project root (`/home/netkiddo01/.gemini/antigravity/scratch/rtnis`):

```bash
# Create virtual environment (if not already created)
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Running Phase 1 Interface Inspector

#### Single Snapshot Mode:
Measures bandwidth over 1.0 second and displays formatted comparison tables:
```bash
python run_phase1.py
```

#### Continuous Live Monitoring:
Updates bandwidth and metrics every second (press `Ctrl+C` to stop):
```bash
python run_phase1.py --watch
```

Custom interval (e.g., every 0.5 seconds):
```bash
python run_phase1.py --watch --interval 0.5
```

#### JSON Output Mode:
Outputs structured JSON suitable for API integrations or scripts:
```bash
python run_phase1.py --json
```

---

## Phase 2: Protocol Identification, Packet Capture & Flow Analysis

Phase 2 introduces packet-level dissection, 5-tuple bidirectional flow aggregation, and educational protocol analysis.

### Features & Capabilities:
1. **Protocol Dissection:** Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, DHCP, HTTP, and TLS/HTTPS.
2. **Metadata-Only Analysis:** Extracts TCP flags (SYN, ACK, FIN, RST, PSH, URG), packet lengths, and endpoints without inspecting or storing payload contents.
3. **Safe TLS SNI Extraction:** Reads unencrypted Server Name Indication (SNI) hostnames from TLS Client Hello handshakes without decrypting payload data.
4. **5-Tuple Bidirectional Flow Tracking:** Aggregates packets into canonical conversations (`protocol:endpoint1<->endpoint2`), tracking byte/packet volume, connection duration, and TCP state transitions (SYN_SENT -> ESTABLISHED -> CLOSED).
5. **Protocol Encyclopedia:** Interactive protocol encyclopedia explaining the role of each protocol in human-friendly terms.
6. **Dual Capture Engine:**
   - **Live Capture:** Sniffs physical interfaces using Scapy `AsyncSniffer` when root/`CAP_NET_RAW` permissions are available.
   - **Synthetic Traffic Generator:** Generates high-fidelity simulated traffic (web browsing, DNS lookups, ARP discovery, ICMP pings, and anomaly injections) allowing 100% of features to be tested and demonstrated without root privileges.

### Phase 2 Execution Instructions:

#### 1. Display Protocol Encyclopedia:
```bash
python run_phase2.py --explain
```

#### 2. Run Interactive Flow Analyzer (Simulated Mode):
```bash
python run_phase2.py --simulate
```

#### 3. Run Live Packet Sniffer (Requires sudo or CAP_NET_RAW):
```bash
sudo /home/netkiddo01/.gemini/antigravity/scratch/rtnis/venv/bin/python run_phase2.py
```
*(If run as a regular user, it automatically falls back to simulated mode with a diagnostic message).*

#### 4. Inject Anomaly Batches for Verification:
```bash
# Inject a TCP SYN port scan simulation
python run_phase2.py --simulate --anomaly syn_scan

# Inject a DNS query flood simulation
python run_phase2.py --simulate --anomaly dns_flood

# Inject a threat-intel watchlist IP interaction
python run_phase2.py --simulate --anomaly watchlist
```

#### 5. Output Flow Snapshot in JSON Format:
```bash
python run_phase2.py --simulate --json
```

---

## Phase 3: Network Health & Quality Assessment

Phase 3 continuously evaluates connection quality, measures latency, tracks jitter and packet loss, correlates kernel drop/error counters, and assigns explainable health scores.

### Health Ratings:
- **`GOOD`**: Nominal latency (< 50ms), 0-1% packet loss, stable carrier.
- **`FAIR`**: Moderate latency (50-150ms), 1-5% loss, or high packet drop count.
- **`POOR`**: Critical latency (> 150-300ms), > 5% packet loss, or persistent interruptions.
- **`DISCONNECTED`**: Carrier down, no IP address assigned, or 100% probe loss.

### Phase 3 Execution Instructions:

#### 1. Single Snapshot Health Check:
```bash
python run_phase3.py
```

#### 2. Continuous Real-Time Health Watch Mode:
```bash
python run_phase3.py --watch --interval 2.0
```

#### 3. Controlled Throughput Benchmark (Non-saturating 5MB download):
```bash
python run_phase3.py --speedtest
```

#### 4. Programmatic JSON Output:
```bash
python run_phase3.py --json
```

---

## Phase 4: Multi-Tier Security Anomaly Detection Engine

Phase 4 introduces explainable, evidence-backed security anomaly detection with three-tier severity classification:

### Anomaly Rules & Severity Tiers:
- **`HIGH` Severity (Immediate Attention Required):**
  - **TCP SYN Port Scan (`TCP_SYN_PORT_SCAN`)**: Detects $\ge 15$ SYN connection probes to distinct destination ports within 3.0 seconds.
  - **Threat-Intel Watchlist Match (`THREAT_INTEL_WATCHLIST_MATCH`)**: Detects network connections involving configured threat-intel watchlist IP indicators.
  - **ARP Conflict / Spoofing (`ARP_SPOOFING_OR_CONFLICT`)**: Detects conflicting hardware MAC addresses claiming an already-mapped IP address.
- **`MEDIUM` Severity (Notable Anomaly):**
  - **Unusual Connection Spike (`UNUSUAL_CONNECTION_SPIKE`)**: Detects $\ge 25$ connection attempts within a 2-second sliding window.
  - **Suspicious Port Access (`SUSPICIOUS_PORT_ACCESS`)**: Detects connections directed to high-risk backdoor/remote shell ports (e.g. 4444, 1337, 31337).
- **`LOW` Severity (Observation / Indicator):**
  - **Abnormal DNS Surge (`ABNORMAL_DNS_RATE_SPIKE`)**: Detects $\ge 25$ DNS queries in 5.0 seconds.
  - **Legacy Plaintext Protocol (`LEGACY_PLAINTEXT_PROTOCOL`)**: Detects unencrypted Telnet (port 23), FTP (port 21), or TFTP.

### Alert Structure:
Every emitted alert contains:
- `timestamp` & `interface`
- `severity` (`LOW`, `MEDIUM`, `HIGH`)
- `rule_name` & `protocol`
- `affected endpoints` (IPs and Ports)
- `detection reason` (clear headline)
- `supporting evidence` (exact measurable metrics)
- `recommended action` (forensic steps and remediation)

### Deduplication & Alert Fatigue Protection:
An intelligent per-incident cooldown mechanism prevents alert floods when an anomaly is ongoing.

### Phase 4 Execution Instructions:

#### 1. Run Interactive Security Dashboard (Simulated Mode):
```bash
python run_phase4.py --simulate
```

#### 2. Test Anomaly Detection with Controlled Injections:
```bash
# Inject TCP SYN Port Scan (Triggers HIGH alert)
python run_phase4.py --simulate --anomaly syn_scan

# Inject Threat-Intel Watchlist Contact (Triggers HIGH alert)
python run_phase4.py --simulate --anomaly watchlist

# Inject DNS Query Flood (Triggers LOW alert)
python run_phase4.py --simulate --anomaly dns_flood
```

#### 3. Programmatic JSON Output:
```bash
python run_phase4.py --simulate --anomaly syn_scan --json
```

---

## Phase 5: Live Web Dashboard & Immediate Alert System

Phase 5 brings together the entire system into a responsive, dark-themed real-time web dashboard powered by Flask, Flask-SocketIO, and Chart.js.

### Dashboard Components:
1. **Network Overview**:
   - Status cards for Ethernet (`eno1`) and Wi-Fi (`wlan0`) with live IP, gateway, and health badges.
   - Real-time throughput cards showing instantaneous Download & Upload speeds in Mbps and formatted byte rates.
   - Connection quality indicators: RTT latency, jitter, packet loss %, and kernel drops.
2. **Visual Traffic Intelligence**:
   - Live Chart.js Bandwidth line chart dynamically streaming upload/download speeds.
   - Live Chart.js Protocol Distribution doughnut chart updating as packets are dissected.
3. **Immediate Security Alert System**:
   - Visual counter pills for HIGH, MEDIUM, LOW, and TOTAL alert counts.
   - Immediate WebSocket push: alerts appear instantly on the dashboard without refreshing the page.
   - Native desktop notifications (`notify-send` on Linux).
   - Interactive Anomaly Injector buttons: trigger a TCP Port Scan, Watchlist Match, or DNS Flood directly from the UI with one click.
   - Acknowledge alert controls persisting to SQLite (`rtnis.db`).
4. **Observed Network Flows Table**:
   - Live table of 5-tuple canonical conversations with protocol, endpoints, state (`ESTABLISHED`/`CLOSED`/`ACTIVE`), traffic volume, duration, and metadata (SNI, DNS query, TCP flags).
5. **Failover Panel (Phase 6 Preview)**:
   - Primary active route, alternative interface status, and toggleable auto-failover safety policy.

### Phase 5 Execution Instructions:

#### 1. Launch the Live Web Dashboard (Simulated Mode - Recommended for Safe Testing):
```bash
python run_phase5.py
```
Open your web browser and navigate to:
```text
http://127.0.0.1:5000
```

#### 2. Launch the Web Dashboard in Live Sniffing Mode (Requires sudo):
```bash
sudo /home/netkiddo01/.gemini/antigravity/scratch/rtnis/venv/bin/python run_phase5.py --live
```

---

## Running Unit Tests

Run the complete test suite (Phases 1, 2, 3, 4, and 5):
```bash
pytest tests/ -v
```

---

## Permissions & Network Scope Notice

### Permissions:
- **Phase 1 (Interface & Network Statistics):** Requires **no elevated permissions**. It runs in regular user space using kernel `/proc` interfaces and Python standard library / psutil.
- **Phase 2 (Packet Capture):** Live packet sniffing via Scapy requires raw socket access (`CAP_NET_RAW` or running with `sudo`). A synthetic packet generator is provided so testing and development can always run in standard user mode.

### Network Visibility Notice:
- Standard network cards operate in host-filtered mode.
- The system observes:
  1. Unicast traffic sent directly to or from your machine.
  2. Broadcast and multicast traffic sent to the local subnet.
- The system **does not** observe private unicast packets between two *other* devices on a modern switched Ethernet or encrypted WPA2/WPA3 Wi-Fi network, unless port mirroring (SPAN) or monitor mode is enabled.
