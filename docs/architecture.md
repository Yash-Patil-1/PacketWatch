# Architecture Overview

## High-Level Architecture

```
┌─────────────┐    ┌───────────────┐    ┌──────────────┐    ┌──────────────┐
│    Reader   │───▶│  FlowBuilder  │───▶│   Detector   │───▶│   Reporter   │
│  (Phase 1)  │    │  (Phase 1)    │    │  (Phase 2)   │    │  (Phase 3)   │
└─────────────┘    └───────────────┘    └──────────────┘    └──────────────┘
       │                   │                    │                   │
       ▼                   ▼                    ▼                   ▼
  PCAP file ───────▶   Packets ───────────▶   Flows ───────────▶  Anomalies
  (.pcap/.pcapng)    (list[Packet])        (list[Flow])        (list[Anomaly])
                                                                      │
                                                                      ▼
                                                               HTML / JSON /
                                                               Terminal Report
```

## Pipeline Stages

### Stage 1: Read

**Input:** PCAP file (.pcap / .pcapng)
**Output:** List of `Packet` objects

The `PcapReader` uses three backends with automatic fallback:

| Backend | Description | Dependencies |
|---------|-------------|--------------|
| **Scapy** | Primary engine — best protocol dissection | `scapy` |
| **pyshark** | Wireshark/TShark engine — optional fallback | `pyshark` + `tshark` |
| **Raw** | Built-in struct-based parser — zero dependencies | None (stdlib) |

The reader falls through to the next backend if the current one returns 0 packets or fails. This ensures maximum compatibility across environments.

Packet parsing extracts:
- Timestamp, source/destination IPs and ports
- Protocol (TCP, UDP, ICMP, OTHER)
- TCP flags (SYN, ACK, FIN, RST, etc.)
- DNS queries (via UDP port 53 payload parsing)
- HTTP method/URI/host (via raw payload inspection)
- Packet length

### Stage 2: Build Flows

**Input:** List of `Packet` objects
**Output:** List of `Flow` objects

The `FlowBuilder` groups packets into bidirectional flows by 5-tuple, normalizing the direction so both sides of a conversation map to the same flow key.

**Flow key algorithm:**
1. Compare source and destination IPs (sort lexicographically)
2. Compare source and destination ports (if IPs are equal)
3. Append protocol

Each `Flow` aggregates:
- Total packets and bytes (bidirectional)
- Bytes sent source-to-destination and destination-to-source
- Packet timestamps for timing analysis
- Start/end times and computed duration
- Bytes-per-second (bps) and packets-per-second (pps) rates
- Outbound detection (private IP → public IP)

### Stage 3: Detect

**Input:** List of `Flow` + List of `Packet`
**Output:** List of `Anomaly` objects

The `Analyzer` orchestrates all registered detectors. Each detector implements `BaseDetector` with a `detect(flows, packets)` method.

**Detector Registry Pattern:**
- `BaseDetector` — Abstract base class with `name`, `description`, `mitre_technique`, `severity`
- `@register` — Decorator that registers a detector class by name
- `_auto_discover()` — Automatically imports all modules in the `detectors/` package on import
- `list_detectors()` — Returns metadata for all registered detectors
- `get_detector(name)` — Returns a fresh instance of a named detector

**Analysis flow:**
1. Analyzer reads all packets and builds flows
2. Each detector's `detect()` method receives both flows and raw packets
3. Detectors return lists of `Anomaly` objects
4. Analyzer sorts anomalies by severity (highest first), then by score (highest first)
5. Detector failures are caught and logged as LOW-severity anomalies (graceful degradation)

### Stage 4: Report

**Input:** `AnalysisResult` object
**Output:** HTML, JSON, and/or terminal files

See [Reporting Guide](reporting.md) for detailed format specifications.

## Data Models

### Packet

```python
@dataclass
class Packet:
    timestamp: float          # Unix timestamp
    src_ip: str               # Source IP address
    dst_ip: str               # Destination IP address
    src_port: int             # Source port
    dst_port: int             # Destination port
    protocol: str             # TCP, UDP, ICMP, OTHER
    length: int               # Total packet length (bytes)
    tcp_flags: str            # Comma-separated flags (SYN,ACK,FIN,RST,PSH,URG)
    info: str                 # Human-readable summary
    dns_query: str            # DNS query domain
    dns_query_type: str       # DNS query type (A, AAAA, TXT, etc.)
    dns_response: str         # DNS response info
    http_method: str          # HTTP method (GET, POST, etc.)
    http_host: str            # HTTP Host header
    http_uri: str             # HTTP request URI
    http_user_agent: str      # HTTP User-Agent header
```

### Flow

```python
@dataclass
class Flow:
    src_ip: str               # Source IP (normalized)
    dst_ip: str               # Destination IP (normalized)
    src_port: int             # Source port
    dst_port: int             # Destination port
    protocol: str             # Transport protocol
    packets: list[Packet]     # Contained packets
    start_time: float         # First packet timestamp
    end_time: float           # Last packet timestamp
    total_bytes: int          # Total bytes (both directions)
    total_packets: int        # Total packet count
    bytes_src_to_dst: int     # Bytes from source to destination
    bytes_dst_to_src: int     # Bytes from destination to source
    packet_times: list[float] # All packet timestamps (for timing analysis)
```

Key computed properties: `duration`, `is_outbound`, `bps`, `pps`

### Anomaly

```python
@dataclass
class Anomaly:
    detector: str                    # Detector name (port_scan, dns_tunnel, etc.)
    severity: AnomalySeverity        # LOW, MEDIUM, HIGH, CRITICAL
    title: str                       # Short anomaly title
    description: str                 # Detailed description with evidence
    source_ip: str                   # Attacker/infected host IP
    destination_ip: str              # Target/C2 server IP
    destination_port: int            # Target port
    score: float                     # Confidence score 0-100
    status: str                      # open, triaged, false_positive, resolved
    evidence: list[dict]             # Packet-level evidence
    details: dict                    # Structured anomaly data
    mitre_technique: str             # MITRE ATT&CK technique ID
    timestamp: float                 # Detection timestamp
```

### AnalysisResult

```python
@dataclass
class AnalysisResult:
    filepath: str                    # Analyzed PCAP path
    packets: list[Packet]            # Parsed packets
    flows: list[Flow]                # Reconstructed flows
    anomalies: list[Anomaly]         # Detected anomalies
    stats: dict                      # Analysis statistics
    duration: float                  # Capture duration
    total_packets: int               # Total packet count
    total_flows: int                 # Total flow count
    start_time: float                # First packet time
    end_time: float                  # Last packet time
```

## Design Decisions

### Why Multi-backend PCAP Reader?

- **Scapy** provides the best protocol dissection (DNS, HTTP fields) when available
- **pyshark/TShark** uses Wireshark's battle-tested dissection engine as a fallback
- **Raw parser** requires zero external dependencies, enabling use in air-gapped or minimal environments
- Automatic fallback ensures PacketWatch works everywhere

### Why Dataclasses for Models?

- Immutable by convention with clean `__repr__`
- Type hints for IDE support and documentation
- Built-in `to_dict()` methods for JSON serialization
- Lightweight — no ORM overhead

### Why Detector Registry Pattern?

- **Auto-discovery**: New detectors are automatically registered when placed in the `detectors/` directory
- **Plugin architecture**: Third-party detectors can be added without modifying core code
- **Selective execution**: Users can run specific detectors via `--detectors` flag
- **Graceful degradation**: A failing detector doesn't crash the entire analysis

### Why Coefficient of Variation for Beacon Detection?

- CV (stddev/mean) normalizes jitter across different interval lengths
- A 5-second jitter on a 10-second interval (CV=0.5) is very different from 5-second jitter on a 60-second interval (CV=0.08)
- Thresholds map naturally to behavioral concepts: CV < 0.25 = low jitter (suspicious), CV < 0.10 = very low jitter (almost certainly automated)

### Why matplotlib Over Other Libraries?

- Built-in with most Python distributions
- Agg backend works headless (no display required in CLI environments)
- Sufficient for static report charts (pie, bar, scatter)
- No additional infrastructure or web dependencies

## File Structure

```
src/packetwatch/
├── __init__.py          # Package metadata (version: 1.0.0)
├── models.py            # Packet, Flow, Anomaly, AnalysisResult dataclasses
├── reader.py            # PcapReader with 3 backends
├── analyzer.py          # Analyzer orchestrator + FlowBuilder
├── reporter.py          # Reporter (HTML, JSON, Terminal)
├── main.py              # CLI entry point (5 subcommands)
│
└── detectors/
    ├── __init__.py      # BaseDetector ABC + registry + auto-discovery
    ├── port_scan.py     # Port scan detection
    ├── dns_tunnel.py    # DNS tunnel detection
    ├── beacon.py        # C2 beacon detection
    ├── brute_force.py   # Brute force detection
    └── exfil.py         # Data exfiltration detection
```

## Flow Diagram: Analysis Pipeline

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Analyzer.analyze()                           │
│                                                                     │
│  ┌──────────┐   ┌─────────────┐   ┌───────────┐   ┌──────────┐    │
│  │ Reader   │──▶│ FlowBuilder │──▶│Detector.1 │──▶│ Sort &   │    │
│  │ (PCAP)   │   │             │   │Detector.2 │   │ Aggregate│    │
│  │          │   │             │   │Detector.3 │   │          │    │
│  │ Packets  │   │ Flows       │   │Detector.4 │   │ Anomalies│    │
│  │          │   │             │   │Detector.5 │   │          │    │
│  └──────────┘   └─────────────┘   └───────────┘   └──────────┘    │
└─────────────────────────────────────────────────────────────────────┘
```
