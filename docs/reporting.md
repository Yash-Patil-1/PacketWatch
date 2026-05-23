# Report Formats

PacketWatch generates three report formats for every analysis run.

## HTML Report

The HTML report is the primary deliverable, designed for handoff to L2 analysts. It features a professional dark theme inspired by GitHub UI.

### Sections

#### 1. Header
- Gradient title with tool name
- Metadata bar: filename, packet count, flow count, anomaly count, duration
- Generation timestamp

#### 2. Summary Cards
- **Total Packets** — with protocol tags
- **Network Flows** — reconstructed flow count
- **Anomalies Detected** — total anomaly count
- **Capture Duration** — with start/end time

#### 3. Severity Mini Cards

Four compact cards showing anomaly count by severity:
| Card | Color | Description |
|------|-------|-------------|
| Critical | `#dc3545` (red) | Highest priority anomalies |
| High | `#fd7e14` (orange) | High priority anomalies |
| Medium | `#ffc107` (yellow) | Medium priority anomalies |
| Low | `#28a745` (green) | Low priority anomalies |

#### 4. Charts Panel

Three matplotlib charts are embedded (saved as PNG in a `charts/` subdirectory):

| Chart | Type | Description |
|-------|------|-------------|
| Severity Distribution | Pie | Proportion of anomalies by severity level |
| Anomalies by Detector | Horizontal bar | Anomaly count per detection module |
| Anomaly Timeline | Scatter | Chronological sequence of anomalies during the capture |

Charts are styled with the `seaborn-v0_8-darkgrid` style when available.

#### 5. Capture Details

Two-column statistics panel:
- **Traffic Summary**: total packets, flows, bytes, duration
- **Protocol Breakdown**: detected protocols with reader backend info

#### 6. Top IP Lists

Ranked lists (up to 10 each) of:
- Top source IPs by anomaly involvement
- Top destination IPs by anomaly involvement

#### 7. Anomaly Details Table

Full-width table with columns:

| Column | Description |
|--------|-------------|
| `#` | Row number |
| **Detector** | Tag with detector name |
| **Severity** | Color-coded badge (Critical/High/Medium/Low) |
| **Title / Description** | Anomaly title with truncated description (expand on hover) |
| **Source IP** | Monospace IP |
| **Dest IP** | Monospace IP |
| **Score** | Visual score bar with color (red ≥ 70, yellow ≥ 40, green < 40) |
| **MITRE** | MITRE ATT&CK technique ID |

### Styling

- Dark background (`#0d1117`)
- Card-based layout with subtle borders (`#30363d`)
- Hover effects on cards, table rows, and IP items
- Responsive grid (adapts to mobile/desktop)
- Monospace font (`SF Mono` / `Consolas`) for technical details
- Smooth transitions on interactive elements

### Empty State

When no anomalies are detected, a centered "No Anomalies Detected" message with a shield icon is displayed instead of an empty table.

## JSON Report

Structured JSON output for programmatic processing and SIEM integration.

### Schema

```json
{
  "report_metadata": {
    "tool": "PacketWatch",
    "version": "1.0.0",
    "analysis_time": "2026-05-23T10:56:43"
  },
  "summary": {
    "filepath": "sample_traffic.pcap",
    "total_packets": 184,
    "total_flows": 48,
    "total_anomalies": 12,
    "duration_seconds": 180.0,
    "start_time": 1000.0,
    "end_time": 1180.0,
    "protocols": ["TCP", "UDP"],
    "reader_backend": "scapy"
  },
  "severity_breakdown": {
    "Critical": 2,
    "High": 6,
    "Medium": 3,
    "Low": 1
  },
  "detector_breakdown": {
    "port_scan": 4,
    "dns_tunnel": 3,
    "beacon": 1,
    "brute_force": 2,
    "exfil": 2
  },
  "anomalies": [
    {
      "detector": "port_scan",
      "severity": "HIGH",
      "title": "TCP SYN Scan Detected",
      "description": "10.0.0.5 scanned 16 unique ports on 192.168.1.1 in 1.2s",
      "source_ip": "10.0.0.5",
      "destination_ip": "192.168.1.1",
      "destination_port": 0,
      "score": 48,
      "status": "open",
      "evidence": [],
      "details": {
        "scan_type": "SYN",
        "port_count": 16,
        "ports": [22, 23, 25, 53, 80, 110, 143, 443, 445, 993, ...],
        "duration": 1.2
      },
      "mitre_technique": "T1046 - Network Service Scanning",
      "timestamp": 1000.0
    }
  ],
  "flows": [
    {
      "src_ip": "10.0.0.5",
      "dst_ip": "192.168.1.1",
      "src_port": 40022,
      "dst_port": 22,
      "protocol": "TCP",
      "start_time": 1000.0,
      "end_time": 1000.05,
      "duration": 0.05,
      "total_bytes": 0,
      "total_packets": 1,
      "bytes_src_to_dst": 0,
      "bytes_dst_to_src": 0
    }
  ],
  "generated_at": "2026-05-23T10:56:43.123456"
}
```

### Usage

- Ingest into SIEM platforms (Splunk, ELK, Sentinel)
- Programmatic analysis with Python scripts
- Automated report archiving and comparison
- Cache for later HTML/terminal report regeneration via `packetwatch report`

## Terminal Report

Colorized console output designed for real-time analysis review.

### Sections

1. **Header** — `=` delimited banner with tool name
2. **Summary Line** — File, packets, flows, anomalies, duration, protocols
3. **Severity Breakdown** — ASCII bar chart of severity distribution
4. **Anomalies by Detector** — Count per detection module
5. **Top Source IPs** — Most frequent anomaly source IPs
6. **Anomaly Details** — Numbered list with severity icons and full details:
   ```
   [1] 🚨 HIGH | port_scan
       Title:       TCP SYN Scan Detected
       Description: 10.0.0.5 scanned 16 unique ports on 192.168.1.1 in 1.2s
       Source IP:   10.0.0.5
       Dest IP:     192.168.1.1
       Score:       48/100
       MITRE:       T1046 - Network Service Scanning
   ```
7. **Flow Summary** — Total flows and total bytes transferred
8. **Footer** — Generation timestamp

### Severity Icons

| Severity | Icon |
|----------|------|
| Critical | 🔴 |
| High | 🚨 |
| Medium | ⚠️ |
| Low | 🟢 |

### Example

```
======================================================================
  PACKETWATCH — Network Traffic Analysis Report
======================================================================

  File:         sample_traffic.pcap
  Packets:      184
  Flows:        48
  Anomalies:    12
  Duration:     180.00s
  Protocols:    TCP, UDP

----------------------------------------------------------------------
  SEVERITY BREAKDOWN
----------------------------------------------------------------------
  Critical       2  ##############################
  High           6  ##################################################
  Medium         3  ############################
  Low            1  ############

----------------------------------------------------------------------
  ANOMALIES BY DETECTOR
----------------------------------------------------------------------
  Port Scan              4
  DNS Tunnel             3
  Brute Force            2
  Data Exfil             2
  C2 Beacon              1
```

## Report Storage

Reports are saved to the specified output directory (default: `./reports/` for the `analyze` command).

```
reports/
├── pw_analysis_sample_traffic.html      # HTML report
├── pw_analysis_sample_traffic.json      # JSON data (SIEM-ready)
├── pw_analysis_sample_traffic.txt       # Terminal text report
└── charts/
    ├── severity_pie.png                 # Severity distribution
    ├── detector_breakdown.png           # Anomalies by detector
    └── anomaly_timeline.png             # Chronological timeline
```

Each analysis run creates a report set named after the PCAP file. The charts directory is embedded alongside the HTML report for portability.

## Regenerating Reports from Cache

The `report` subcommand allows regenerating HTML and terminal reports from a previously saved JSON file:

```bash
packetwatch analyze capture.pcap --output ./cache --format json
packetwatch report cache/pw_analysis_capture.json --format html
```

This is useful for:
- Sharing analysis results without re-running detection
- Generating different output formats from a single analysis
- Batch processing archived JSON analyses
