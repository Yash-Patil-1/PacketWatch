"""
PacketWatch - Analyzer

Orchestrates PCAP analysis: reads packets, builds flows, runs all registered
detectors, and aggregates results.
"""

from collections import defaultdict
from typing import Optional

from .models import Packet, Flow, Anomaly, AnomalySeverity, AnalysisResult
from .reader import PcapReader
from .detectors import list_detectors, get_detector


class FlowBuilder:
    """Builds bidirectional flows from raw packets."""

    def build(self, packets: list[Packet]) -> list[Flow]:
        """Group packets into flows by 5-tuple (src_ip, dst_ip, src_port, dst_port, protocol)."""
        if not packets:
            return []

        flow_map: dict[str, list[Packet]] = defaultdict(list)

        for pkt in packets:
            # Normalize direction: always store with lower IP first for bidirectionality
            key = self._flow_key(pkt)
            flow_map[key].append(pkt)

        flows = []
        for key, pkts in flow_map.items():
            flow = Flow.from_packets(pkts)
            flows.append(flow)

        return sorted(flows, key=lambda f: f.start_time)

    @staticmethod
    def _flow_key(pkt: Packet) -> str:
        """Create a bidirectional flow key."""
        # Sort IPs so both directions map to same key
        if pkt.src_ip < pkt.dst_ip:
            return f"{pkt.src_ip}:{pkt.src_port}-{pkt.dst_ip}:{pkt.dst_port}-{pkt.protocol}"
        elif pkt.src_ip > pkt.dst_ip:
            return f"{pkt.dst_ip}:{pkt.dst_port}-{pkt.src_ip}:{pkt.src_port}-{pkt.protocol}"
        else:
            # Same IP - use port order
            if pkt.src_port < pkt.dst_port:
                return f"{pkt.src_ip}:{pkt.src_port}-{pkt.dst_ip}:{pkt.dst_port}-{pkt.protocol}"
            else:
                return f"{pkt.dst_ip}:{pkt.dst_port}-{pkt.src_ip}:{pkt.src_port}-{pkt.protocol}"


class Analyzer:
    """Orchestrates full PCAP analysis - reads, builds flows, runs detectors."""

    def __init__(self, reader: Optional[PcapReader] = None, detector_names: Optional[list[str]] = None):
        self.reader = reader or PcapReader()
        self.flow_builder = FlowBuilder()

        # Select detectors to run
        available = list_detectors()
        if detector_names:
            self.detectors = {}
            for name in detector_names:
                if name in available:
                    self.detectors[name] = get_detector(name)
                else:
                    raise ValueError(f"Unknown detector: {name}. Available: {list(available.keys())}")
        else:
            self.detectors = {name: get_detector(name) for name in available}

    def analyze(self, filepath: str) -> AnalysisResult:
        """Run full analysis on a PCAP file.

        Args:
            filepath: Path to the PCAP file.

        Returns:
            AnalysisResult with packets, flows, anomalies, and stats.
        """
        # Read packets
        packets = self.reader.read_pcap(filepath)
        if not packets:
            return AnalysisResult(
                filepath=filepath,
                stats={"error": "No packets found or file could not be parsed"},
            )

        # Build flows
        flows = self.flow_builder.build(packets)

        # Compute basic stats
        start_time = packets[0].timestamp if packets else 0.0
        end_time = packets[-1].timestamp if packets else 0.0
        duration = end_time - start_time

        total_bytes = sum(p.length for p in packets)
        protocols = set(p.protocol for p in packets)

        stats = {
            "total_packets": len(packets),
            "total_flows": len(flows),
            "total_bytes": total_bytes,
            "duration_seconds": round(duration, 2),
            "protocols": sorted(protocols),
            "reader_backend": self.reader.backend,
        }

        # Run all detectors
        all_anomalies: list[Anomaly] = []
        for detector_name, detector in self.detectors.items():
            try:
                anomalies = detector.detect(flows, packets)
                for a in anomalies:
                    a.timestamp = a.timestamp or start_time
                all_anomalies.extend(anomalies)
            except Exception as e:
                # Log detector failure but continue with other detectors
                all_anomalies.append(Anomaly(
                    detector=detector_name,
                    severity=AnomalySeverity.LOW,
                    title=f"Detector error: {e}",
                    description=f"Detector {detector_name} failed: {e}",
                    source_ip="",
                ))

        # Sort by severity (highest first), then by score (highest first)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_anomalies.sort(key=lambda a: (
            severity_order.get(str(a.severity), 99),
            -a.score,
        ))

        return AnalysisResult(
            filepath=filepath,
            packets=packets,
            flows=flows,
            anomalies=all_anomalies,
            stats=stats,
            duration=duration,
            total_packets=len(packets),
            total_flows=len(flows),
            start_time=start_time,
            end_time=end_time,
        )

    def analyze_packets(self, packets: list[Packet]) -> AnalysisResult:
        """Run analysis on already-parsed packets (no file reading needed)."""
        flows = self.flow_builder.build(packets)

        start_time = packets[0].timestamp if packets else 0.0
        end_time = packets[-1].timestamp if packets else 0.0
        duration = end_time - start_time

        total_bytes = sum(p.length for p in packets)
        protocols = set(p.protocol for p in packets)

        stats = {
            "total_packets": len(packets),
            "total_flows": len(flows),
            "total_bytes": total_bytes,
            "duration_seconds": round(duration, 2),
            "protocols": sorted(protocols),
        }

        all_anomalies: list[Anomaly] = []
        for detector_name, detector in self.detectors.items():
            try:
                anomalies = detector.detect(flows, packets)
                all_anomalies.extend(anomalies)
            except Exception as e:
                all_anomalies.append(Anomaly(
                    detector=detector_name,
                    severity=AnomalySeverity.LOW,
                    title=f"Detector error: {e}",
                    description=f"Detector {detector_name} failed: {e}",
                    source_ip="",
                ))

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_anomalies.sort(key=lambda a: (
            severity_order.get(str(a.severity), 99),
            -a.score,
        ))

        return AnalysisResult(
            filepath="",
            packets=packets,
            flows=flows,
            anomalies=all_anomalies,
            stats=stats,
            duration=duration,
            total_packets=len(packets),
            total_flows=len(flows),
            start_time=start_time,
            end_time=end_time,
        )
