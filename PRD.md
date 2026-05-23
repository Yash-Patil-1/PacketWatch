# PacketWatch — Network Traffic Analyzer & Anomaly Detector

## Overview
PacketWatch is a CLI tool that reads PCAP files, analyzes network traffic patterns, and detects suspicious activity — port scans, DNS tunneling, C2 beaconing, brute force attempts, and data exfiltration. Built for SOC analysts, threat hunters, and security students.

## Why This Project?
Network traffic analysis is a core SOC skill. PacketWatch demonstrates practical ability to parse raw packets, reconstruct network flows, and apply detection logic at the network layer — complementing LogSentinel (log-based detection) and Incident Responder (automated response).

## Detection Modules

| Detector | Anomaly | Method |
|----------|---------|--------|
| **Port Scan** | SYN scan, FIN scan, Xmas tree, NULL scan | TCP flag analysis, unique destination ports, connection attempts per second |
| **DNS Tunnel** | DNS data exfiltration over TXT queries | Shannon entropy on domain names, TXT record size anomalies, query frequency |
| **C2 Beacon** | Command & control periodic communication | Timing interval regularity, jitter analysis, periodic connection patterns |
| **Brute Force** | SSH/RDP password guessing | SYN bursts to port 22/3389, TCP RST patterns, connection rate |
| **Data Exfil** | Large outbound data transfers | Per-flow byte counts, source-to-destination ratio, connection duration outliers |

## CLI Commands

```bash
packetwatch analyze sample.pcap                     # Analyze PCAP with all detectors
packetwatch analyze sample.pcap --detectors dns,beacon  # Run specific detectors only
packetwatch analyze sample.pcap --verbose              # Verbose output
packetwatch list-detectors                             # List all available detectors
packetwatch info sample.pcap                           # PCAP file summary
packetwatch report --from-json analysis.json           # Generate HTML report from cached analysis
```

## Output Formats
- **Terminal**: Colorized anomaly table with severity badges
- **JSON**: Structured output for SIEM ingestion
- **HTML**: Interactive report with packet-level evidence, charts, and timeline

## Tech Stack
- Python 3.10+, Scapy (primary PCAP parsing), pyshark (optional TShark-based parsing)
- matplotlib / plotly for charts
- Jinja2 for HTML templates
- pytest + pytest-cov for testing

## Phases

### Phase 1: Project Setup + Data Models + PCAP Reader
- Directory structure, PRD, models.py, reader.py (dual Scapy + pyshark), initial tests

### Phase 2: Detection Engine
- All 5 detectors with registry pattern, analyzer.py orchestrator, corresponding tests

### Phase 3: Reporting Engine
- Terminal output, JSON export, interactive HTML report with charts

### Phase 4: CLI
- argparse CLI, sample PCAPs, end-to-end integration tests

### Phase 5: Packaging + Documentation
- pyproject.toml, README, docs, GitHub Actions CI
