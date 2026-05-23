"""
C2 Beacon Detector

Detects command and control beaconing activity including:
- Periodic connection patterns with low jitter
- Regular time intervals between connections
- Constant packet sizes and patterns

MITRE ATT&CK: T1571 - Non-Standard Port
"""

import statistics
from collections import defaultdict

from ..models import Packet, Flow, Anomaly, AnomalySeverity
from . import BaseDetector, register


@register
class BeaconDetector(BaseDetector):
    """Detects C2 beaconing via timing jitter analysis."""

    name = "beacon"
    description = "Detects C2 beacon communication via timing interval regularity analysis"
    mitre_technique = "T1571 - Non-Standard Port"
    severity = "HIGH"

    # Thresholds
    MIN_INTERVALS = 5            # Minimum intervals needed for analysis
    LOW_JITTER_THRESHOLD = 0.25  # Coefficient of variation — low jitter indicates beacon
    VERY_LOW_JITTER_THRESHOLD = 0.10  # Very regular — almost certainly automated
    BEACON_TIMEOUT = 300.0       # Max seconds between beacons to consider it the same beacon
    MIN_BEACON_INTERVAL = 1.0    # Minimum beacon interval (ignore sub-second, likely not C2)

    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        anomalies: list[Anomaly] = []

        # Analyze flow timing patterns
        flow_anomalies = self._analyze_flow_timing(flows)
        anomalies.extend(flow_anomalies)

        # Analyze packet-level timing for finer-grained detection
        packet_anomalies = self._analyze_packet_timing(packets, flows)
        anomalies.extend(packet_anomalies)

        return anomalies

    def _analyze_flow_timing(self, flows: list[Flow]) -> list[Anomaly]:
        """Analyze flow start times for periodic patterns."""
        anomalies: list[Anomaly] = []

        # Group by destination (potential C2)
        dest_flows: dict[str, list[Flow]] = defaultdict(list)
        for flow in flows:
            if flow.protocol == "TCP" and flow.total_packets >= 2:
                key = f"{flow.dst_ip}:{flow.dst_port}"
                dest_flows[key].append(flow)

        for dest_key, flow_list in dest_flows.items():
            if len(flow_list) < self.MIN_INTERVALS:
                continue

            # Calculate intervals between flow start times
            sorted_flows = sorted(flow_list, key=lambda f: f.start_time)
            intervals = []
            for i in range(1, len(sorted_flows)):
                interval = sorted_flows[i].start_time - sorted_flows[i - 1].start_time
                if self.MIN_BEACON_INTERVAL <= interval <= self.BEACON_TIMEOUT:
                    intervals.append(interval)

            if len(intervals) < self.MIN_INTERVALS - 1:
                continue

            self._check_beacon_pattern(intervals, sorted_flows, dest_key, anomalies)

        return anomalies

    def _analyze_packet_timing(self, packets: list[Packet], flows: list[Flow]) -> list[Anomaly]:
        """Analyze packet-level timing for beacon patterns within flows."""
        anomalies: list[Anomaly] = []

        # Use packet_times from flows for finer analysis
        for flow in flows:
            times = flow.packet_times
            if len(times) < self.MIN_INTERVALS:
                continue

            intervals = []
            for i in range(1, len(times)):
                interval = times[i] - times[i - 1]
                if self.MIN_BEACON_INTERVAL <= interval <= self.BEACON_TIMEOUT:
                    intervals.append(interval)

            if len(intervals) < self.MIN_INTERVALS - 1:
                continue

            if len(intervals) >= 2:
                try:
                    mean_interval = statistics.mean(intervals)
                    stdev = statistics.stdev(intervals)
                    cv = stdev / mean_interval if mean_interval > 0 else 1.0

                    if cv <= self.LOW_JITTER_THRESHOLD:
                        severity = AnomalySeverity.HIGH if cv <= self.VERY_LOW_JITTER_THRESHOLD else AnomalySeverity.MEDIUM
                        anomalies.append(Anomaly(
                            detector=self.name,
                            severity=severity,
                            title="C2 Beacon Pattern Detected (Packet Level)",
                            description=f"Regular packet intervals to {flow.dst_ip}:{flow.dst_port} — mean: {mean_interval:.1f}s, jitter: {cv:.1%}",
                            source_ip=flow.src_ip,
                            destination_ip=flow.dst_ip,
                            destination_port=flow.dst_port,
                            score=min(100, int((1 - cv) * 100)),
                            details={
                                "mean_interval": round(mean_interval, 2),
                                "jitter_cv": round(cv, 4),
                                "interval_count": len(intervals),
                                "analysis_level": "packet",
                            },
                            mitre_technique=self.mitre_technique,
                            timestamp=times[0],
                        ))
                except statistics.StatisticsError:
                    continue

        return anomalies

    def _check_beacon_pattern(self, intervals: list[float], sorted_flows: list[Flow],
                              dest_key: str, anomalies: list[Anomaly]) -> None:
        """Check if intervals form a beacon pattern and create anomaly if so."""
        if len(intervals) < 2:
            return

        try:
            mean_interval = statistics.mean(intervals)
            stdev = statistics.stdev(intervals)
            cv = stdev / mean_interval if mean_interval > 0 else 1.0
        except statistics.StatisticsError:
            return

        if cv > self.LOW_JITTER_THRESHOLD:
            return

        # Determine severity based on jitter
        severity = AnomalySeverity.HIGH if cv <= self.VERY_LOW_JITTER_THRESHOLD else AnomalySeverity.MEDIUM

        dst_ip, dst_port = dest_key.split(":")
        anomalies.append(Anomaly(
            detector=self.name,
            severity=severity,
            title="C2 Beacon Pattern Detected",
            description=f"Regular connections to {dest_key} every ~{mean_interval:.0f}s (jitter: {cv:.1%}, intervals: {len(intervals)})",
            source_ip=sorted_flows[0].src_ip,
            destination_ip=dst_ip,
            destination_port=int(dst_port),
            score=min(100, int((1 - cv) * 100)),
            details={
                "mean_interval": round(mean_interval, 2),
                "jitter_cv": round(cv, 4),
                "interval_count": len(intervals),
                "min_interval": round(min(intervals), 2),
                "max_interval": round(max(intervals), 2),
                "analysis_level": "flow",
            },
            mitre_technique=self.mitre_technique,
            timestamp=sorted_flows[0].start_time,
        ))
