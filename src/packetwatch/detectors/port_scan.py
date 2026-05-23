"""
Port Scan Detector

Detects TCP port scanning activity including:
- SYN scans (half-open scans)
- FIN scans (stealth scans)
- Xmas tree scans (FIN+PSH+URG flags)
- NULL scans (no flags set)

MITRE ATT&CK: T1046 - Network Service Scanning
"""

from collections import defaultdict

from ..models import Packet, Flow, Anomaly, AnomalySeverity
from . import BaseDetector, register


@register
class PortScanDetector(BaseDetector):
    """Detects TCP port scanning behavior."""

    name = "port_scan"
    description = "Detects TCP port scanning activity (SYN, FIN, Xmas, NULL scans)"
    mitre_technique = "T1046 - Network Service Scanning"
    severity = "HIGH"

    # Thresholds
    SYN_SCAN_THRESHOLD = 10       # Unique ports in window
    SYN_SCAN_WINDOW = 2.0         # Seconds
    STEALTH_SCAN_THRESHOLD = 5    # Unique ports for stealth scans

    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        anomalies: list[Anomaly] = []

        # Analyze packets for scan patterns
        syn_scanners = self._analyze_syn_scan(packets)
        stealth_scanners = self._analyze_stealth_scans(packets)

        for src_ip, info in syn_scanners.items():
            anomalies.append(Anomaly(
                detector=self.name,
                severity=AnomalySeverity.HIGH,
                title="TCP SYN Scan Detected",
                description=f"{src_ip} scanned {info['port_count']} unique ports on {info['target']} in {info['duration']:.1f}s",
                source_ip=src_ip,
                destination_ip=info['target'],
                score=min(100, int(info['port_count'] * 3)),
                details={
                    "scan_type": "SYN",
                    "port_count": info['port_count'],
                    "ports": sorted(info['ports'])[:50],
                    "duration": round(info['duration'], 2),
                },
                mitre_technique=self.mitre_technique,
                timestamp=info['first_seen'],
            ))

        for src_ip, info in stealth_scanners.items():
            scan_type = info['scan_type']
            anomalies.append(Anomaly(
                detector=self.name,
                severity=AnomalySeverity.MEDIUM,
                title=f"TCP {scan_type} Scan Detected",
                description=f"{src_ip} performed a {scan_type} scan on {info['target']} ({info['port_count']} ports)",
                source_ip=src_ip,
                destination_ip=info['target'],
                score=min(80, int(info['port_count'] * 10)),
                details={
                    "scan_type": scan_type,
                    "port_count": info['port_count'],
                    "ports": sorted(info['ports'])[:50],
                },
                mitre_technique=self.mitre_technique,
                timestamp=info['first_seen'],
            ))

        # Analyze flows for banner-grab patterns
        self._analyze_flow_patterns(flows, anomalies)

        return anomalies

    def _analyze_syn_scan(self, packets: list[Packet]) -> dict:
        """Detect SYN scans: multiple SYN packets to different ports from same source."""
        scanners: dict = {}

        # Group packets by source IP
        syn_to_target: dict[str, dict] = defaultdict(lambda: {
            "ports": set(), "target": "", "first_seen": 0.0, "last_seen": 0.0
        })

        for pkt in packets:
            if pkt.protocol != "TCP":
                continue
            if "SYN" not in (pkt.tcp_flags or ""):
                continue
            if "ACK" in (pkt.tcp_flags or ""):
                continue  # SYN-ACK is a response, not a scan

            src_ip = pkt.src_ip
            dst_ip = pkt.dst_ip
            dst_port = pkt.dst_port

            entry = syn_to_target[f"{src_ip}->{dst_ip}"]
            entry["ports"].add(dst_port)
            entry["target"] = dst_ip
            if not entry["first_seen"] or pkt.timestamp < entry["first_seen"]:
                entry["first_seen"] = pkt.timestamp
            if pkt.timestamp > entry["last_seen"]:
                entry["last_seen"] = pkt.timestamp

        for key, info in syn_to_target.items():
            duration = info["last_seen"] - info["first_seen"]
            port_count = len(info["ports"])
            src_ip = key.split("->")[0]

            if port_count >= self.SYN_SCAN_THRESHOLD and duration <= self.SYN_SCAN_WINDOW:
                scanners[src_ip] = {
                    "port_count": port_count,
                    "target": info["target"],
                    "ports": list(info["ports"]),
                    "first_seen": info["first_seen"],
                    "duration": duration if duration > 0 else 0.001,
                }

        return scanners

    def _analyze_stealth_scans(self, packets: list[Packet]) -> dict:
        """Detect FIN, Xmas, and NULL scans."""
        scanners: dict = {}

        stealth_to_target: dict[str, dict] = defaultdict(lambda: {
            "ports": set(), "target": "", "scan_type": "", "first_seen": 0.0
        })

        for pkt in packets:
            if pkt.protocol != "TCP":
                continue

            flags_str = pkt.tcp_flags or ""
            flags_set = set(flags_str.split(",")) if flags_str else set()

            scan_type = None
            if not flags_set or flags_set == {""}:
                scan_type = "NULL"
            elif flags_set == {"FIN"}:
                scan_type = "FIN"
            elif flags_set == {"FIN", "PSH", "URG"}:
                scan_type = "Xmas"

            if scan_type is None:
                continue

            src_ip = pkt.src_ip
            dst_ip = pkt.dst_ip
            dst_port = pkt.dst_port

            entry = stealth_to_target[f"{src_ip}->{dst_ip}"]
            entry["ports"].add(dst_port)
            entry["target"] = dst_ip
            entry["scan_type"] = scan_type
            if not entry["first_seen"] or pkt.timestamp < entry["first_seen"]:
                entry["first_seen"] = pkt.timestamp

        for key, info in stealth_to_target.items():
            port_count = len(info["ports"])
            src_ip = key.split("->")[0]

            if port_count >= self.STEALTH_SCAN_THRESHOLD:
                scanners[src_ip] = {
                    "port_count": port_count,
                    "target": info["target"],
                    "ports": list(info["ports"]),
                    "scan_type": info["scan_type"],
                    "first_seen": info["first_seen"],
                }

        return scanners

    def _analyze_flow_patterns(self, flows: list[Flow], anomalies: list[Anomaly]) -> None:
        """Analyze flows for scan-related patterns like many short connections."""
        scanner_flows: dict[str, dict] = defaultdict(lambda: {
            "flow_count": 0, "targets": set(), "ports": set()
        })

        for flow in flows:
            if flow.protocol != "TCP":
                continue
            # Short flows with few packets might be scan probes
            if flow.duration < 1.0 and flow.total_packets <= 3:
                scanner_flows[flow.src_ip]["flow_count"] += 1
                scanner_flows[flow.src_ip]["targets"].add(flow.dst_ip)
                scanner_flows[flow.src_ip]["ports"].add(flow.dst_port)

        for src_ip, info in scanner_flows.items():
            if info["flow_count"] >= self.SYN_SCAN_THRESHOLD:
                anomalies.append(Anomaly(
                    detector=self.name,
                    severity=AnomalySeverity.LOW,
                    title="Suspicious Connection Pattern",
                    description=f"{src_ip} has {info['flow_count']} short connections to {len(info['targets'])} targets",
                    source_ip=src_ip,
                    score=30,
                    details={
                        "short_flow_count": info["flow_count"],
                        "unique_targets": len(info["targets"]),
                        "unique_ports": len(info["ports"]),
                    },
                    mitre_technique=self.mitre_technique,
                ))
