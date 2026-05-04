# Net_Sentinel 🛡️

> **Automated Network Intrusion Detection System** — real-time packet analysis and anomaly flagging built with Python & Scapy.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![Scapy](https://img.shields.io/badge/Scapy-2.5%2B-green)](https://scapy.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen)](#testing)

---

## Overview

Net_Sentinel is a lightweight, extensible **NIDS (Network Intrusion Detection System)** that operates entirely in user-space.  
It captures live traffic from any network interface, parses every packet layer by layer, and evaluates each frame against a library of **11 detection rules** covering the most common attack vectors — from SYN floods to ARP spoofing to DNS amplification attacks.

All alerts are colour-coded to the terminal in real time, persisted to **JSON-lines** and **CSV** log files, and summarised in a human-readable JSON report on shutdown.

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                      Net_Sentinel                        │
│                                                          │
│  ┌──────────────┐    ┌──────────────┐    ┌───────────┐  │
│  │PacketCapture │───▶│AnomalyDetect │───▶│AlertLogger│  │
│  │  (Scapy)     │    │  (11 rules)  │    │JSON / CSV │  │
│  └──────────────┘    └──────────────┘    └───────────┘  │
│         │                    │                           │
│   raw packets           Alert objects                    │
│   per-layer parsing     rate trackers                    │
│   BPF filtering         ARP table                        │
└──────────────────────────────────────────────────────────┘
```

### Modules

| File | Responsibility |
|---|---|
| `net_sentinel/capture.py` | Raw packet capture via Scapy; normalises every packet into a flat dict |
| `net_sentinel/detector.py` | Stateful rule engine with sliding-window rate trackers |
| `net_sentinel/alert_logger.py` | JSONL + CSV persistence, console colour output, summary reports |
| `net_sentinel/sentinel.py` | Orchestrator; CLI entry point; graceful shutdown |

---

## Detection Rules

| ID | Rule | Severity | Technique |
|---|---|---|---|
| R001 | Traffic to high-risk ports (Telnet, SMB, RDP…) | HIGH | Static rule |
| R002 | TCP NULL scan (no flags set) | MEDIUM | Flag analysis |
| R003 | TCP XMAS scan (FIN+PSH+URG) | MEDIUM | Flag analysis |
| R004 | Port scan (≥20 SYNs across ≥15 ports in 5 s) | HIGH | Sliding window |
| R005 | SYN flood (≥100 SYNs/s to one destination) | CRITICAL | Rate tracker |
| R006 | ICMP flood (≥50 ICMP packets in 10 s from one source) | HIGH | Rate tracker |
| R007 | DNS amplification (≥30 DNS replies to one destination in 10 s) | HIGH | Rate tracker |
| R008 | Large payload ≥10 KB — possible data exfiltration | MEDIUM | Byte count |
| R009 | Cleartext protocol in use (FTP, Telnet, HTTP, POP3, IMAP) | LOW | Port rule |
| R010 | ARP spoofing — IP↔MAC mapping changed | CRITICAL | ARP table diff |
| R011 | External host probing internal service (SSH, MySQL, Redis…) | HIGH | Subnet check |

---

## Quick Start

### Prerequisites

```bash
# Linux / macOS
sudo apt install python3 python3-pip   # or brew install python
```

> **Root / Administrator privileges are required** for raw packet capture.

### Installation

```bash
git clone https://github.com/YOUR_USERNAME/Net_Sentinel.git
cd Net_Sentinel

# Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

### Run

```bash
# Auto-detect interface, capture all traffic
sudo net-sentinel

# Specify interface and BPF filter
sudo net-sentinel -i eth0 -f "tcp"

# Watch only port 443
sudo net-sentinel -i eth0 -f "tcp port 443"

# Verbose debug output
sudo net-sentinel -v
```

### CLI Options

```
usage: net-sentinel [-h] [-i INTERFACE] [-f BPF_FILTER] [-l LOG_DIR] [-v]

  -i, --interface   Network interface (default: auto-detected)
  -f, --filter      BPF filter expression (default: capture all)
  -l, --log-dir     Directory for alert logs   (default: ./logs)
  -v, --verbose     Enable debug-level logging
```

---

## Output

### Terminal

```
  _   _      _     ____            _   _            _
 | \ | | ___| |_  / ___|  ___ _ _| |_(_)_ __   ___| |
 ...

[14:32:01] [CRITICAL] [R005] SYN flood detected: 142 SYNs/s to 192.168.1.1:80
[14:32:02] [HIGH    ] [R004] Possible port scan from 10.0.0.5: 23 SYNs in 5s across 18 ports
[14:32:03] [MEDIUM  ] [R008] Large payload (12340 bytes) — possible data exfiltration

  Packets:   48,291 | Alerts:    17 | CRIT: 2 | HIGH: 9 | MED: 5 | LOW: 1
```

### Log files

```
logs/
├── alerts_2025-06-01.jsonl   # one JSON object per alert
├── alerts_2025-06-01.csv     # spreadsheet-friendly
└── report.json               # summary written on shutdown
```

**Sample `report.json`:**

```json
{
  "generated_at": "2025-06-01T14:45:00",
  "total_alerts": 17,
  "by_severity": { "CRITICAL": 2, "HIGH": 9, "MEDIUM": 5, "LOW": 1 },
  "top_rules": [["R004", 6], ["R001", 4], ["R009", 3]],
  "top_source_ips": [["10.0.0.5", 8], ["203.0.113.22", 5]]
}
```

---

## Testing

```bash
pip install pytest
pytest tests/ -v
```

The test suite covers all 11 detection rules including threshold logic, ARP table diffing, and false-positive checks.

---

## Use Cases

- **Home lab monitoring** — detect rogue devices or port scanners on your LAN
- **CTF / red-team lab** — observe attack traffic as it happens
- **Security coursework** — study real IDS rule logic with clean, readable Python
- **Portfolio demonstration** — extend with new rules or plug in a ML classifier

---

## Extending

Adding a new detection rule takes ~10 lines:

```python
# In detector.py — add a method to AnomalyDetector
def _rule_my_new_rule(self, pkt: dict) -> List[Alert]:
    if some_condition(pkt):
        return [Alert(
            rule_id="R012",
            severity=Severity.HIGH,
            description="Describe what was detected",
            src_ip=pkt.get("src_ip"),
            dst_ip=pkt.get("dst_ip"),
            protocol=pkt.get("protocol"),
        )]
    return []

# Then call it inside analyse():
alerts += self._rule_my_new_rule(packet)
```

---

## Roadmap

- [ ] Web dashboard (Flask + WebSocket live feed)
- [ ] ML-based anomaly scoring (Isolation Forest)
- [ ] PCAP replay mode for offline analysis
- [ ] Slack / email alert notifications
- [ ] Geo-IP enrichment for external IPs
- [ ] Docker container for rootless capture via `--cap-add NET_RAW`

---

## License

MIT — see [LICENSE](LICENSE).

---

## Disclaimer

Net_Sentinel is intended for **authorised monitoring of networks you own or have explicit written permission to test**. Unauthorised interception of network traffic may be illegal in your jurisdiction.
