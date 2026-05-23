"""
Data Exfiltration Detector

Detects data exfiltration via:
- Large outbound data volumes (>1MB to external IPs)
- Imbalanced source-to-destination byte ratios
- Connection duration outliers
- Unusual outbound transfers on non-standard ports

MITRE ATT&CK: T1048 - Exfiltration Over Alternative Protocol
"""

from collections import defaultdict
import statistics

from ..models import Packet, Flow, Anomaly, AnomalySeverity
from . import BaseDetector, register


@register
class ExfilDetector(BaseDetector):
    """Detects data exfiltration via outbound volume and pattern analysis."""

    name = "exfil"
    description = "Detects data exfiltration via outbound volume anomalies and byte ratio analysis"
    mitre_technique = "T1048 - Exfiltration Over Alternative Protocol"
    severity = "HIGH"

    # Thresholds
    LARGE_FLOW_BYTES = 1_000_000          # 1 MB — large outbound flow
    VERY_LARGE_FLOW_BYTES = 10_000_000    # 10 MB — very large outbound flow
    BYTE_RATIO_THRESHOLD = 10.0           # src_to_dst / dst_to_src ratio
    DURATION_ZSCORE = 3.0                 # Z-score for duration outliers
    NON_STANDARD_PORTS = {21, 53, 443, 8443, 993, 995, 8080, 22}

    # Common standard ports (exclude these from anomaly detection by default)
    STANDARD_PORTS = {80, 443, 22, 25, 53, 123, 143, 993, 995, 110, 587}

    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        anomalies: list[Anomaly] = []

        if not flows:
            return anomalies

        # Analyze individual flows
        flow_anomalies = self._analyze_large_flows(flows)
        anomalies.extend(flow_anomalies)

        # Analyze aggregate per-source
        source_anomalies = self._analyze_source_totals(flows)
        anomalies.extend(source_anomalies)

        # Analyze duration outliers
        duration_anomalies = self._analyze_duration_outliers(flows)
        anomalies.extend(duration_anomalies)

        return anomalies

    def _analyze_large_flows(self, flows: list[Flow]) -> list[Anomaly]:
        """Detect individual flows with excessive outbound data."""
        anomalies: list[Anomaly] = []

        for flow in flows:
            if not flow.is_outbound:
                continue

            # Check for large outbound transfers
            if flow.bytes_src_to_dst < self.LARGE_FLOW_BYTES:
                continue

            severity = AnomalySeverity.HIGH if flow.bytes_src_to_dst >= self.VERY_LARGE_FLOW_BYTES else AnomalySeverity.MEDIUM

            is_non_standard = flow.dst_port not in self.STANDARD_PORTS

            anomaly = Anomaly(
                detector=self.name,
                severity=severity,
                title="Large Outbound Data Transfer",
                description=f"{flow.src_ip} sent {self._format_bytes(flow.bytes_src_to_dst)} to {flow.dst_ip}:{flow.dst_port} ({flow.total_packets} packets)",
                source_ip=flow.src_ip,
                destination_ip=flow.dst_ip,
                destination_port=flow.dst_port,
                score=min(100, int(flow.bytes_src_to_dst / self.LARGE_FLOW_BYTES * 50)),
                details={
                    "bytes_sent": flow.bytes_src_to_dst,
                    "bytes_received": flow.bytes_dst_to_src,
                    "bytes_formatted": self._format_bytes(flow.bytes_src_to_dst),
                    "packet_count": flow.total_packets,
                    "duration_seconds": round(flow.duration, 2),
                    "non_standard_port": is_non_standard,
                    "protocol": flow.protocol,
                },
                mitre_technique=self.mitre_technique,
                timestamp=flow.start_time,
            )
            anomalies.append(anomaly)

        return anomalies

    def _analyze_source_totals(self, flows: list[Flow]) -> list[Anomaly]:
        """Detect sources with unusual aggregate outbound totals."""
        anomalies: list[Anomaly] = []

        # Aggregate outbound data per source
        source_totals: dict[str, dict] = defaultdict(lambda: {
            "total_out": 0,
            "total_in": 0,
            "targets": set(),
            "ports": set(),
            "flow_count": 0,
            "start_time": float('inf'),
            "end_time": 0.0,
        })

        for flow in flows:
            if not flow.is_outbound:
                continue

            src = flow.src_ip
            entry = source_totals[src]
            entry["total_out"] += flow.bytes_src_to_dst
            entry["total_in"] += flow.bytes_dst_to_src
            entry["targets"].add(flow.dst_ip)
            entry["ports"].add(flow.dst_port)
            entry["flow_count"] += 1
            entry["start_time"] = min(entry["start_time"], flow.start_time)
            entry["end_time"] = max(entry["end_time"], flow.end_time)

        for src_ip, info in source_totals.items():
            # Check byte ratio imbalance
            if info["total_in"] > 0:
                ratio = info["total_out"] / info["total_in"]
            elif info["total_out"] > 0:
                ratio = float('inf')
            else:
                continue

            if ratio >= self.BYTE_RATIO_THRESHOLD and info["total_out"] >= 100_000:
                score = min(80, int(ratio * 5)) if ratio != float('inf') else 80
                anomalies.append(Anomaly(
                    detector=self.name,
                    severity=AnomalySeverity.MEDIUM,
                    title="Unbalanced Data Transfer Ratio",
                    description=f"{src_ip} sent {self._format_bytes(info['total_out'])} but received only {self._format_bytes(info['total_in'])} (ratio: {ratio:.1f}:1)",
                    source_ip=src_ip,
                    score=score,
                    details={
                        "bytes_sent": info["total_out"],
                        "bytes_received": info["total_in"],
                        "ratio": round(ratio, 1),
                        "unique_targets": len(info["targets"]),
                        "unique_ports": len(info["ports"]),
                        "flow_count": info["flow_count"],
                        "duration_seconds": round(info["end_time"] - info["start_time"], 1),
                    },
                    mitre_technique=self.mitre_technique,
                    timestamp=info["start_time"],
                ))

        return anomalies

    def _analyze_duration_outliers(self, flows: list[Flow]) -> list[Anomaly]:
        """Detect flows with unusually long durations compared to peers."""
        anomalies: list[Anomaly] = []

        # Group flows by source IP for peer comparison
        source_flows: dict[str, list[Flow]] = defaultdict(list)
        for flow in flows:
            source_flows[flow.src_ip].append(flow)

        for src_ip, flow_list in source_flows.items():
            if len(flow_list) < 5:
                continue  # Need enough data for statistical comparison

            durations = [f.duration for f in flow_list if f.duration > 0]
            if len(durations) < 5:
                continue

            try:
                mean_dur = statistics.mean(durations)
                stdev_dur = statistics.stdev(durations)
            except statistics.StatisticsError:
                continue

            if stdev_dur == 0:
                continue

            for flow in flow_list:
                if flow.duration <= 0:
                    continue
                zscore = (flow.duration - mean_dur) / stdev_dur
                if zscore >= self.DURATION_ZSCORE and flow.bytes_src_to_dst > 50_000:
                    anomalies.append(Anomaly(
                        detector=self.name,
                        severity=AnomalySeverity.LOW,
                        title="Outlier Connection Duration",
                        description=f"{flow.src_ip} connection to {flow.dst_ip}:{flow.dst_port} is {zscore:.1f} stddevs above mean",
                        source_ip=flow.src_ip,
                        destination_ip=flow.dst_ip,
                        destination_port=flow.dst_port,
                        score=min(50, int(zscore * 10)),
                        details={
                            "duration_seconds": round(flow.duration, 2),
                            "zscore": round(zscore, 2),
                            "mean_duration": round(mean_dur, 2),
                            "bytes_sent": flow.bytes_src_to_dst,
                            "bytes_formatted": self._format_bytes(flow.bytes_src_to_dst),
                        },
                        mitre_technique=self.mitre_technique,
                        timestamp=flow.start_time,
                    ))

        return anomalies

    @staticmethod
    def _format_bytes(bytes_count: int) -> str:
        """Format byte count to human-readable string."""
        if bytes_count >= 1_000_000_000:
            return f"{bytes_count / 1_000_000_000:.1f} GB"
        elif bytes_count >= 1_000_000:
            return f"{bytes_count / 1_000_000:.1f} MB"
        elif bytes_count >= 1_000:
            return f"{bytes_count / 1_000:.1f} KB"
        return f"{bytes_count} B"
