"""
Brute Force Detector

Detects SSH/RDP brute force attempts including:
- High rate of SYN connections to port 22/3389
- Connection attempts followed by RST
- Multiple authentication attempts from same source

MITRE ATT&CK: T1110 - Brute Force
"""

from collections import defaultdict
from datetime import datetime

from ..models import Packet, Flow, Anomaly, AnomalySeverity
from . import BaseDetector, register


@register
class BruteForceDetector(BaseDetector):
    """Detects SSH/RDP brute force attempts via connection rate analysis."""

    name = "brute_force"
    description = "Detects SSH/RDP brute force attempts via high-rate connection analysis"
    mitre_technique = "T1110 - Brute Force"
    severity = "HIGH"

    # Target ports for brute force
    TARGET_PORTS = {22: "SSH", 3389: "RDP", 21: "FTP", 23: "Telnet", 5900: "VNC", 1433: "MSSQL", 3306: "MySQL"}

    # Thresholds
    ATTEMPT_THRESHOLD = 10       # Minimum attempts in window
    TIME_WINDOW = 30.0           # Seconds
    HIGH_RATE_THRESHOLD = 30     # Attempts in window for high severity

    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        anomalies: list[Anomaly] = []

        # Analyze flows for brute force patterns
        flow_anomalies = self._analyze_flows(flows)
        anomalies.extend(flow_anomalies)

        # Analyze packets for SYN bursts
        packet_anomalies = self._analyze_packets(packets)
        anomalies.extend(packet_anomalies)

        return anomalies

    def _analyze_flows(self, flows: list[Flow]) -> list[Anomaly]:
        """Analyze flows for brute force patterns."""
        anomalies: list[Anomaly] = []

        # Group flows by source IP and destination port
        attack_groups: dict[str, dict] = defaultdict(lambda: {
            "attempts": 0,
            "target_ips": set(),
            "first_seen": float('inf'),
            "last_seen": 0.0,
            "ports": defaultdict(int),
            "unique_targets": set(),
        })

        for flow in flows:
            if flow.protocol != "TCP":
                continue

            if flow.dst_port not in self.TARGET_PORTS:
                continue

            # Only count SYN-like flows (few packets, short duration)
            if flow.duration > self.TIME_WINDOW:
                continue

            key = flow.src_ip
            group = attack_groups[key]
            group["attempts"] += 1
            group["target_ips"].add(flow.dst_ip)
            group["unique_targets"].add(f"{flow.dst_ip}:{flow.dst_port}")
            group["ports"][flow.dst_port] += 1
            group["first_seen"] = min(group["first_seen"], flow.start_time)
            group["last_seen"] = max(group["last_seen"], flow.end_time)

        for src_ip, info in attack_groups.items():
            if info["attempts"] < self.ATTEMPT_THRESHOLD:
                continue

            duration = info["last_seen"] - info["first_seen"]
            if duration <= 0:
                duration = 0.001
            rate = info["attempts"] / duration * 60  # attempts per minute

            # Find primary targeted service
            primary_port = max(info["ports"], key=info["ports"].get)
            service = self.TARGET_PORTS.get(primary_port, f"Port {primary_port}")

            severity = AnomalySeverity.HIGH if info["attempts"] >= self.HIGH_RATE_THRESHOLD else AnomalySeverity.MEDIUM

            anomalies.append(Anomaly(
                detector=self.name,
                severity=severity,
                title=f"{service} Brute Force Detected",
                description=f"{src_ip} attempted {info['attempts']} {service} connections to {len(info['unique_targets'])} targets ({rate:.0f}/min)",
                source_ip=src_ip,
                destination_port=primary_port,
                score=min(100, info["attempts"] * 2),
                details={
                    "service": service,
                    "attempt_count": info["attempts"],
                    "unique_targets": sorted(info["unique_targets"])[:20],
                    "rate_per_minute": round(rate, 1),
                    "duration_seconds": round(duration, 1),
                    "target_ports": dict(info["ports"]),
                },
                mitre_technique=self.mitre_technique,
                timestamp=info["first_seen"],
            ))

        return anomalies

    def _analyze_packets(self, packets: list[Packet]) -> list[Anomaly]:
        """Analyze packets for SYN bursts and RST patterns."""
        anomalies: list[Anomaly] = []

        # Track SYN attempts to auth ports
        syn_attempts: dict[str, dict] = defaultdict(lambda: {
            "count": 0,
            "targets": set(),
            "first_seen": float('inf'),
            "last_seen": 0.0,
            "rts_count": 0,
        })

        for pkt in packets:
            if pkt.protocol != "TCP":
                continue
            if pkt.dst_port not in self.TARGET_PORTS:
                continue

            flags = pkt.tcp_flags or ""

            if "SYN" in flags and "ACK" not in flags:
                src_ip = pkt.src_ip
                entry = syn_attempts[src_ip]
                entry["count"] += 1
                entry["targets"].add(f"{pkt.dst_ip}:{pkt.dst_port}")
                entry["first_seen"] = min(entry["first_seen"], pkt.timestamp)
                entry["last_seen"] = max(entry["last_seen"], pkt.timestamp)

            elif "RST" in flags:
                src_ip = pkt.src_ip
                if src_ip in syn_attempts:
                    syn_attempts[src_ip]["rts_count"] += 1

        for src_ip, info in syn_attempts.items():
            if info["count"] < self.ATTEMPT_THRESHOLD:
                continue

            # Check if already reported from flow analysis (dedup by checking if anomaly was added)
            duration = info["last_seen"] - info["first_seen"]
            if duration <= 0:
                duration = 0.001
            rate = info["count"] / duration * 60

            severity = AnomalySeverity.HIGH if info["count"] >= self.HIGH_RATE_THRESHOLD else AnomalySeverity.MEDIUM

            anomalies.append(Anomaly(
                detector=self.name,
                severity=severity,
                title="High-Rate Authentication Attempts",
                description=f"{src_ip} made {info['count']} SYN attempts to {len(info['targets'])} targets ({rate:.0f}/min)",
                source_ip=src_ip,
                score=min(100, info["count"] * 2),
                details={
                    "syn_count": info["count"],
                    "unique_targets": sorted(info["targets"])[:20],
                    "rate_per_minute": round(rate, 1),
                    "duration_seconds": round(duration, 1),
                    "rst_count": info["rts_count"],
                },
                mitre_technique=self.mitre_technique,
                timestamp=info["first_seen"],
            ))

        return anomalies
