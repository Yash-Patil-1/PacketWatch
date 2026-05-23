# Usage Guide

## Command-Line Interface

```
usage: packetwatch [-h] [--version] {info,analyze,list-detectors,version,report} ...

Network Traffic Analyzer & Anomaly Detector

Commands:
  info              Show PCAP file info (packets, protocols, duration)
  analyze           Analyze PCAP for anomalies
  list-detectors    List available detection modules
  version           Show detailed version and system information
  report            Generate reports from cached JSON analysis
```

## Subcommands

### info — PCAP File Information

Display summary information about a PCAP file without full analysis.

```
packetwatch info <pcap>
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `pcap` | Path to PCAP file |

**Output:**
- Total packet count
- First and last packet timestamps
- Capture duration
- Detected protocols (TCP, UDP, ICMP, etc.)

**Example:**
```bash
$ packetwatch info sample_traffic.pcap
[+] Loaded 184 packets from sample_traffic.pcap
    First packet: 1000.0
    Last packet:  1992.5
    Duration:     992.50s
    Protocols:    TCP, UDP
```

### analyze — Full PCAP Analysis

Run all detection modules against a PCAP file and optionally generate reports.

```
packetwatch analyze <pcap> [--output DIR] [--format {html,json,terminal,all}]
                             [--detectors LIST] [--verbose]
```

**Arguments:**

| Flag | Description | Default |
|------|-------------|---------|
| `pcap` | Path to PCAP file | Required |
| `--output, -o` | Output directory for reports | Disabled (no reports) |
| `--format, -f` | Report format: html, json, terminal, all | all |
| `--detectors` | Comma-separated detector names to run | All registered detectors |
| `--verbose, -v` | Show per-detector anomaly breakdown | False |

**Examples:**

1. **Basic analysis:**
   ```bash
   packetwatch analyze sample_traffic.pcap
   ```

2. **With verbose output:**
   ```bash
   packetwatch analyze sample_traffic.pcap --verbose
   ```

3. **Run specific detectors only:**
   ```bash
   packetwatch analyze sample_traffic.pcap --detectors port_scan,beacon
   ```

4. **Generate HTML report only:**
   ```bash
   packetwatch analyze sample_traffic.pcap --output ./reports --format html
   ```

5. **Generate all report formats:**
   ```bash
   packetwatch analyze sample_traffic.pcap --output ./reports --format all
   ```

6. **Analyze custom PCAP from another directory:**
   ```bash
   packetwatch analyze /path/to/capture.pcap --verbose --output ./analysis
   ```

### list-detectors — View Available Detection Modules

List all registered detectors with descriptions, severity levels, and MITRE ATT&CK mappings.

```
packetwatch list-detectors
```

**Example:**
```bash
$ packetwatch list-detectors
[+] 5 detectors available:

  port_scan
    Description: Detects TCP port scanning activity (SYN, FIN, Xmas, NULL scans)
    Severity:    HIGH

  dns_tunnel
    Description: Detects DNS tunneling via high-entropy domains, oversized TXT records, and query volume anomalies
    Severity:    MEDIUM

  beacon
    Description: Detects C2 beacon communication via timing interval regularity analysis
    Severity:    HIGH

  brute_force
    Description: Detects SSH/RDP brute force attempts via high-rate connection analysis
    Severity:    HIGH

  exfil
    Description: Detects data exfiltration via outbound volume anomalies and byte ratio analysis
    Severity:    HIGH
```

### version — Detailed Version Information

Show PacketWatch version, reader backend, and Python version.

```
packetwatch version
```

**Example:**
```bash
$ packetwatch version
PacketWatch 1.0.0
  Description: CLI tool for PCAP analysis and network anomaly detection
  Reader backend: scapy
  Python: 3.13.0
```

### report — Regenerate Reports from Cached JSON

Generate HTML and/or terminal reports from a previously saved JSON analysis file.

```
packetwatch report <json_file> [--output DIR] [--format {html,json,terminal,all}]
```

**Arguments:**

| Flag | Description | Default |
|------|-------------|---------|
| `json_file` | Path to JSON analysis file (from `--format json`) | Required |
| `--output, -o` | Output directory | Same directory as JSON file |
| `--format, -f` | Report format: html, json, terminal, all | all |

**Examples:**

1. **Basic regeneration:**
   ```bash
   packetwatch report reports/pw_analysis_sample_traffic.json
   ```

2. **Regenerate only HTML:**
   ```bash
   packetwatch report reports/pw_analysis_sample_traffic.json --format html
   ```

3. **Custom output directory:**
   ```bash
   packetwatch report reports/pw_analysis_sample_traffic.json --output ./new_reports
   ```

## Pipeline Architecture

The `analyze` command runs in 4 stages:

1. **Read** — Parse PCAP file using the best available backend (Scapy → pyshark → raw)
2. **Build Flows** — Group packets into bidirectional flows by 5-tuple
3. **Detect** — Run each detection module against flows and packets
4. **Report** — (Optional) Generate HTML, JSON, and terminal reports
