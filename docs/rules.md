# Detection Rules Reference

PacketWatch ships with 5 detection modules covering common network attack patterns. Each module implements heuristic-based analysis with configurable thresholds.

## Detection Module Reference

### Port Scan (T1046)

**Detector:** `port_scan`
**Default Severity:** HIGH
**MITRE ATT&CK:** T1046 — Network Service Scanning

#### Detection Methods

**1. SYN Scan Detection**
Analyzes TCP packets for SYN-only connections (no ACK) to multiple ports from the same source IP.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `SYN_SCAN_THRESHOLD` | 10 ports | Minimum unique ports in window to trigger |
| `SYN_SCAN_WINDOW` | 2.0 seconds | Time window for counting scan attempts |

*Scoring: `min(100, port_count * 3)`*

**2. Stealth Scan Detection**
Detects FIN, Xmas (FIN+PSH+URG), and NULL scans by analyzing unusual TCP flag combinations.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `STEALTH_SCAN_THRESHOLD` | 5 ports | Minimum unique ports to trigger |

*Scoring: `min(80, port_count * 10)`*

**3. Connection Pattern Analysis**
Analyzes flows for many short-duration connections (<1s, ≤3 packets) to different destinations.

| Threshold | Default |
|-----------|---------|
| Short flows to trigger | 10 |

*Scoring: 30 (informational)*

#### Example Detection

```
10.0.0.5 scanned 16 unique ports on 192.168.1.1 in 1.2s
  → SYN scan: ports [22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 3306, 3389, 8080, 8443]
  → Severity: HIGH, Score: 48/100
```

#### False Positive Considerations

- Vulnerability scanners (Nmap, Nessus) will trigger this detector
- Rapid connection retries from misconfigured clients may appear as scans
- Consider whitelisting authorized scanning sources

---

### DNS Tunnel (T1572)

**Detector:** `dns_tunnel`
**Default Severity:** MEDIUM
**MITRE ATT&CK:** T1572 — Protocol Tunneling

#### Detection Methods

**1. High-Entropy Domain Analysis**
Uses Shannon entropy to detect algorithmically generated or encoded domain names used for DNS tunneling.

| Threshold | Default | Description |
|-----------|---------|-------------|
| `ENTROPY_THRESHOLD` | 4.0 | Shannon entropy — suspicious |
| `HIGH_ENTROPY_THRESHOLD` | 4.5 | Shannon entropy — high confidence |

*Scoring: `min(100, entropy * 20)`, Severity escalates to HIGH at ≥4.5*

Shannon entropy measures the randomness of a string. Natural domain names like "google" have low entropy (~2.5), while encoded tunnel data like "x7Gk9mQ2pR5vBn4w" has high entropy (~4.0+).

**2. Oversized TXT Record Detection**
Detects DNS responses with unusually large payloads (common in DNS tunneling tools like iodine and dnscat2).

| Threshold | Default | Description |
|-----------|---------|-------------|
| `TXT_SIZE_THRESHOLD` | 512 bytes | Minimum response size to consider oversized |

*Scoring: `min(100, max_size / 10)`*

**3. Query Volume Analysis**
Detects excessive DNS query rates from a single source, which may indicate data exfiltration.

| Threshold | Default | Description |
|-----------|---------|-------------|
| `QUERY_RATE_THRESHOLD` | 30 queries/min | Minimum rate for suspicion |
| `HIGH_QUERY_RATE` | 60 queries/min | Rate for high confidence |

*Scoring: `min(100, rate_per_minute)`, Severity escalates to HIGH at ≥60/min*

#### Example Detection

```
192.168.1.100 queried high-entropy domain 'x7Gk9mQ2pR5vBn4w.evil-tunnel.xyz' (entropy: 4.52)
  → Severity: HIGH, Score: 90/100
```

#### False Positive Considerations

- CDN domains (akamai, cloudflare) may have high-entropy subdomains
- Dynamic DNS services can generate randomized-looking hostnames
- Normal DNS queries to rarely-visited sites may appear unusual in isolation

---

### C2 Beacon (T1571)

**Detector:** `beacon`
**Default Severity:** HIGH
**MITRE ATT&CK:** T1571 — Non-Standard Port

#### Detection Methods

**1. Flow Timing Analysis**
Analyzes the timing intervals between connections to the same destination. Uses the **coefficient of variation** (CV = stddev / mean) to measure interval regularity.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `MIN_INTERVALS` | 5 | Minimum intervals needed for analysis |
| `LOW_JITTER_THRESHOLD` | 0.25 (25%) | CV threshold for beacon suspicion |
| `VERY_LOW_JITTER_THRESHOLD` | 0.10 (10%) | CV threshold for high confidence |
| `BEACON_TIMEOUT` | 300 seconds | Max interval between beacons |
| `MIN_BEACON_INTERVAL` | 1.0 seconds | Min interval (ignore sub-second) |

*Scoring: `min(100, (1 - CV) * 100)`, Severity: HIGH at ≤10% CV, MEDIUM at ≤25% CV*

**2. Packet Timing Analysis**
Performs the same analysis at the packet level within individual flows for finer-grained detection.

#### Detection Logic

The coefficient of variation normalizes jitter by the mean interval:
- Human behavior: CV > 0.5 (highly irregular)
- Automated script: CV ~ 0.2-0.4 (moderately regular)
- C2 beacon: CV < 0.1 (very regular, machine-precise timing)

#### Example Detection

```
Regular connections to 203.0.113.5:443 every ~60s (jitter: 0.0%, intervals: 7)
  → Severity: CRITICAL, Score: 100/100
```

#### False Positive Considerations

- Monitoring/health check systems poll at regular intervals
- API rate limiters and keepalive mechanisms
- Scheduled data sync operations

---

### Brute Force (T1110)

**Detector:** `brute_force`
**Default Severity:** HIGH
**MITRE ATT&CK:** T1110 — Brute Force

#### Detection Methods

**1. Flow-Based Analysis**
Detects patterns of many short-duration connections to authentication ports from the same source.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `ATTEMPT_THRESHOLD` | 10 attempts | Minimum attempts in window |
| `TIME_WINDOW` | 30 seconds | Analysis window |
| `HIGH_RATE_THRESHOLD` | 30 attempts | Threshold for HIGH severity |

*Target ports: 22 (SSH), 3389 (RDP), 21 (FTP), 23 (Telnet), 5900 (VNC), 1433 (MSSQL), 3306 (MySQL)*

*Scoring: `min(100, attempts * 2)`, Severity: HIGH at ≥30 attempts*

**2. Packet-Based Analysis**
Detects SYN bursts to authentication ports and tracks RST patterns indicating rejected connections.

*Same thresholds as flow-based analysis.*

#### Example Detection

```
192.168.1.200 attempted 20 SSH connections to 1 targets (100/min)
  → SSH Brute Force Detected
  → Severity: HIGH, Score: 40/100
```

#### False Positive Considerations

- Legitimate users mistyping passwords
- Automated CI/CD deployments doing key rotations
- Misconfigured SSH clients with rapid reconnect

---

### Data Exfiltration (T1048)

**Detector:** `exfil`
**Default Severity:** HIGH
**MITRE ATT&CK:** T1048 — Exfiltration Over Alternative Protocol

#### Detection Methods

**1. Large Flow Detection**
Identifies individual outbound flows (internal → external) with unusually high data volumes.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `LARGE_FLOW_BYTES` | 1 MB | Minimum flow size |
| `VERY_LARGE_FLOW_BYTES` | 10 MB | Threshold for HIGH severity |

*Scoring: `min(100, bytes / LARGE_FLOW_BYTES * 50)`, Severity: HIGH at ≥10 MB*

Standard ports (80, 443, 22, 25, 53, 123, 143, 993, 995, 110, 587) are excluded from non-standard port suspicion.

**2. Source Total Analysis**
Aggregates all outbound data per source IP and checks for imbalanced send/receive ratios.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `BYTE_RATIO_THRESHOLD` | 10:1 | Send/receive ratio |
| Minimum bytes for ratio check | 100 KB | — |

*Scoring: `min(80, ratio * 5)`, Capped at 80 for infinite ratios*

**3. Duration Outlier Analysis**
Uses Z-score analysis to identify connections with unusually long durations compared to other flows from the same source.

| Parameter | Default | Description |
|-----------|---------|-------------|
| `DURATION_ZSCORE` | 3.0 | Standard deviations above mean |
| Minimum flows for comparison | 5 | — |

*Scoring: `min(50, zscore * 10)`*

#### Example Detection

```
10.0.0.10 sent 2.0 MB to 203.0.113.200:443 (50 packets)
  → Large Outbound Data Transfer
  → Severity: HIGH, Score: 100/100
```

#### False Positive Considerations

- Large file uploads (email attachments, cloud storage)
- Video streaming or VoIP traffic
- Database backups or data migration
- Software update downloads (ingress, not egress)

## Threshold Tuning Guide

Each detector exposes class-level constants that can be adjusted for sensitivity:

**To reduce false positives** (decrease sensitivity):
```
SYN_SCAN_THRESHOLD = 20        # Was 10
ENTROPY_THRESHOLD = 4.5         # Was 4.0
LOW_JITTER_THRESHOLD = 0.15     # Was 0.25
ATTEMPT_THRESHOLD = 20          # Was 10
LARGE_FLOW_BYTES = 5_000_000    # Was 1_000_000
```

**To increase detection** (increase sensitivity):
```
SYN_SCAN_THRESHOLD = 5          # Was 10
QUERY_RATE_THRESHOLD = 15       # Was 30
LOW_JITTER_THRESHOLD = 0.35     # Was 0.25
ATTEMPT_THRESHOLD = 5           # Was 10
```

To customize thresholds, create a subclass in your own module:

```python
from packetwatch.detectors.port_scan import PortScanDetector

class SensitivePortScan(PortScanDetector):
    SYN_SCAN_THRESHOLD = 5  # More sensitive
    SYN_SCAN_WINDOW = 5.0   # Longer window
```

## Evidence Format

Each anomaly includes evidence fields for forensic investigation:

```python
{
    "detector": "port_scan",
    "severity": "HIGH",
    "title": "TCP SYN Scan Detected",
    "description": "10.0.0.5 scanned 16 unique ports on 192.168.1.1",
    "source_ip": "10.0.0.5",
    "destination_ip": "192.168.1.1",
    "details": {
        "scan_type": "SYN",
        "port_count": 16,
        "ports": [22, 23, 25, ...],     # First 50 ports
        "duration": 1.2
    },
    "mitre_technique": "T1046 - Network Service Scanning",
    "score": 48,
    "evidence": [],                      # Packet-level evidence (future)
}
```

## Related Documentation

- [Architecture](architecture.md) — How detectors integrate with the pipeline
- [Development](development.md) — How to add new detection modules
