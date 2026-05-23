"""Tests for PacketWatch detection modules."""

from packetwatch.models import Packet, Flow, Anomaly, AnomalySeverity
from packetwatch.detectors.port_scan import PortScanDetector
from packetwatch.detectors.dns_tunnel import DnsTunnelDetector, shannon_entropy
from packetwatch.detectors.beacon import BeaconDetector
from packetwatch.detectors.brute_force import BruteForceDetector
from packetwatch.detectors.exfil import ExfilDetector
from packetwatch.analyzer import Analyzer, FlowBuilder


# ---------------------------------------------------------------------------
# Helper: create packets quickly
# ---------------------------------------------------------------------------

def make_tcp_packet(src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=40000, dst_port=80,
                     timestamp=1000.0, length=64, tcp_flags="SYN") -> Packet:
    pkt = Packet(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="TCP",
        length=length,
        tcp_flags=tcp_flags,
        info=f"{src_ip}:{src_port} > {dst_ip}:{dst_port}",
    )
    return pkt


def make_dns_packet(src_ip="1.1.1.1", dst_ip="8.8.8.8", src_port=40000, dst_port=53,
                     timestamp=1000.0, length=80, dns_query="") -> Packet:
    pkt = Packet(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol="UDP",
        length=length,
        info=f"DNS query: {dns_query}",
        dns_query=dns_query,
    )
    return pkt


def make_flow(src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=40000, dst_port=80,
              protocol="TCP", start_time=0.0, end_time=1.0,
              total_bytes=500, total_packets=5, packets=None) -> Flow:
    flow = Flow(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        start_time=start_time,
        end_time=end_time,
        total_bytes=total_bytes,
        total_packets=total_packets,
        packets=packets or [],
    )
    if packets:
        for p in packets:
            flow.add_packet(p)
    return flow


# ---------------------------------------------------------------------------
# Tests: Port Scan Detector
# ---------------------------------------------------------------------------

class TestPortScanDetector:
    def setup_method(self):
        self.detector = PortScanDetector()

    def test_syn_scan_detected(self):
        """10+ SYNs to different ports in <2s should be detected."""
        packets = []
        for port in range(1, 15):  # 14 unique ports
            packets.append(make_tcp_packet(
                src_ip="10.0.0.5", dst_ip="192.168.1.1",
                dst_port=port, timestamp=1000.0 + port * 0.1,
                tcp_flags="SYN",
            ))
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) >= 1
        assert anomalies[0].detector == "port_scan"
        assert "SYN" in anomalies[0].title
        assert "10.0.0.5" in anomalies[0].source_ip

    def test_no_scan_normal_traffic(self):
        """Normal traffic with few SYNs should not trigger."""
        packets = [
            make_tcp_packet(src_ip="10.0.0.5", dst_ip="192.168.1.1", dst_port=80, tcp_flags="SYN"),
            make_tcp_packet(src_ip="10.0.0.5", dst_ip="192.168.1.1", dst_port=443, tcp_flags="SYN"),
            make_tcp_packet(src_ip="10.0.0.5", dst_ip="192.168.1.1", dst_port=80, tcp_flags="SYN,ACK"),
        ]
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) == 0

    def test_fin_scan_detected(self):
        """5+ FIN-only packets to different ports should be detected."""
        packets = []
        for port in range(1, 8):  # 7 ports
            packets.append(make_tcp_packet(
                src_ip="10.0.0.99", dst_ip="192.168.1.1",
                dst_port=port, tcp_flags="FIN",
            ))
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) >= 1
        assert "FIN" in anomalies[0].details.get("scan_type", "")

    def test_null_scan_detected(self):
        """5+ NULL packets (no flags) to different ports should be detected."""
        packets = []
        for port in range(1, 8):
            packets.append(make_tcp_packet(
                src_ip="10.0.0.7", dst_ip="192.168.1.1",
                dst_port=port, tcp_flags="",
            ))
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) >= 1
        assert "NULL" in anomalies[0].details.get("scan_type", "")

    def test_syn_ack_not_scanned(self):
        """SYN-ACK packets should not be counted as scan attempts."""
        src_ip = "10.0.0.50"
        packets = [
            make_tcp_packet(src_ip=src_ip, dst_ip="192.168.1.1", dst_port=port,
                           tcp_flags="SYN,ACK")
            for port in range(1, 15)
        ]
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) == 0


# ---------------------------------------------------------------------------
# Tests: DNS Tunnel Detector
# ---------------------------------------------------------------------------

class TestDnsTunnelDetector:
    def setup_method(self):
        self.detector = DnsTunnelDetector()

    def test_shannon_entropy(self):
        """Shannon entropy calculations should be correct."""
        # Low entropy: repeated characters
        assert shannon_entropy("aaaaaa") < 1.0
        # High entropy: random-looking string
        high = shannon_entropy("x7Gk9mQ2pR5vBn4w")
        assert high > 3.5
        # Empty string
        assert shannon_entropy("") == 0.0

    def test_high_entropy_domain_detected(self):
        """Domains with high entropy subdomains should be flagged."""
        packets = [
            make_dns_packet(
                src_ip="192.168.1.10",
                dns_query="x7Gk9mQ2pR5vBn4w.malicious-tunnel.xyz",
                timestamp=1000.0,
            ),
            make_dns_packet(
                src_ip="192.168.1.10",
                dns_query="aB3xY8zP0qL2mN5v.malicious-tunnel.xyz",
                timestamp=1001.0,
            ),
        ]
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) >= 1
        assert anomalies[0].detector == "dns_tunnel"
        assert "entropy" in anomalies[0].title.lower()

    def test_normal_domain_not_flagged(self):
        """Normal domains should have low entropy and not be flagged."""
        packets = [
            make_dns_packet(src_ip="192.168.1.10", dns_query="google.com"),
            make_dns_packet(src_ip="192.168.1.10", dns_query="api.github.com"),
            make_dns_packet(src_ip="192.168.1.10", dns_query="mail.google.com"),
        ]
        anomalies = self.detector.detect([], packets)
        # No high-entropy anomalies expected
        entropy_anomalies = [a for a in anomalies if "entropy" in a.title.lower()]
        assert len(entropy_anomalies) == 0

    def test_high_query_volume_detected(self):
        """Many DNS queries from same source should be flagged."""
        packets = []
        for i in range(40):  # 40 queries in quick succession
            packets.append(make_dns_packet(
                src_ip="192.168.1.100",
                dns_query=f"domain{i}.com",
                timestamp=1000.0 + i * 0.5,  # 20 seconds total
            ))
        anomalies = self.detector.detect([], packets)
        volume_anomalies = [a for a in anomalies if "query" in a.title.lower()]
        assert len(volume_anomalies) >= 1

    def test_empty_dns_no_anomalies(self):
        """No DNS packets should produce no anomalies."""
        packets = [
            make_tcp_packet(src_ip="1.1.1.1", dst_ip="2.2.2.2", dst_port=80),
        ]
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) == 0


# ---------------------------------------------------------------------------
# Tests: Beacon Detector
# ---------------------------------------------------------------------------

class TestBeaconDetector:
    def setup_method(self):
        self.detector = BeaconDetector()

    def test_regular_interval_beacon_detected(self):
        """Connections at very regular intervals should be detected as beacon."""
        flows = []
        base_time = 1000.0
        for i in range(8):
            flow = Flow(
                src_ip="10.0.0.50",
                dst_ip="203.0.113.5",
                src_port=40000,
                dst_port=443,
                protocol="TCP",
                start_time=base_time + i * 60.0,  # Exactly 60s intervals
                end_time=base_time + i * 60.0 + 0.5,
                total_bytes=2048,
                total_packets=6,
            )
            flows.append(flow)

        anomalies = self.detector.detect(flows, [])
        beacon_anomalies = [a for a in anomalies if "beacon" in a.title.lower()]
        assert len(beacon_anomalies) >= 1
        assert "203.0.113.5" in beacon_anomalies[0].description or beacon_anomalies[0].destination_ip == "203.0.113.5"

    def test_jittery_traffic_not_beacon(self):
        """Irregular intervals should not be flagged."""
        flows = []
        base_time = 1000.0
        # Deterministic jitter values that are highly irregular
        jitters = [-25, 18, -30, 22, -20, 15, -28, 19]
        for i in range(8):
            flows.append(Flow(
                src_ip="10.0.0.50",
                dst_ip="203.0.113.5",
                src_port=40000,
                dst_port=443,
                protocol="TCP",
                start_time=base_time + i * 60.0 + jitters[i],
                end_time=base_time + i * 60.0 + jitters[i] + 0.5,
                total_bytes=2048,
                total_packets=6,
            ))
        anomalies = self.detector.detect(flows, [])
        beacon_anomalies = [a for a in anomalies if "beacon" in a.title.lower()]
        assert len(beacon_anomalies) == 0

    def test_few_flows_no_beacon(self):
        """Fewer than MIN_INTERVALS flows should not be flagged."""
        flows = []
        for i in range(3):  # Only 3 flows
            flows.append(Flow(
                src_ip="10.0.0.50",
                dst_ip="203.0.113.5",
                src_port=40000,
                dst_port=443,
                protocol="TCP",
                start_time=1000.0 + i * 60.0,
                end_time=1000.0 + i * 60.0 + 0.5,
            ))
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) == 0

    def test_empty_flows_no_anomalies(self):
        anomalies = self.detector.detect([], [])
        assert len(anomalies) == 0


# ---------------------------------------------------------------------------
# Tests: Brute Force Detector
# ---------------------------------------------------------------------------

class TestBruteForceDetector:
    def setup_method(self):
        self.detector = BruteForceDetector()

    def test_ssh_brute_force_detected(self):
        """Many short flows to port 22 should be detected."""
        flows = []
        base_time = 1000.0
        for i in range(15):  # 15 attempts
            flows.append(Flow(
                src_ip="192.168.1.100",
                dst_ip="10.0.0.1",
                src_port=50000 + i,
                dst_port=22,  # SSH
                protocol="TCP",
                start_time=base_time + i * 0.5,
                end_time=base_time + i * 0.5 + 0.1,
                total_bytes=100,
                total_packets=3,
            ))
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) >= 1
        assert "brute_force" in anomalies[0].detector
        assert "SSH" in anomalies[0].title

    def test_rdp_brute_force_detected(self):
        """Many short flows to port 3389 should be detected."""
        flows = []
        for i in range(12):
            flows.append(Flow(
                src_ip="10.0.0.200",
                dst_ip="192.168.1.1",
                src_port=60000 + i,
                dst_port=3389,
                protocol="TCP",
                start_time=2000.0 + i * 0.3,
                end_time=2000.0 + i * 0.3 + 0.1,
                total_bytes=200,
                total_packets=3,
            ))
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) >= 1
        assert "RDP" in anomalies[0].title

    def test_normal_auth_not_flagged(self):
        """A few auth attempts should not trigger."""
        flows = []
        for i in range(3):
            flows.append(Flow(
                src_ip="10.0.0.100",
                dst_ip="192.168.1.1",
                src_port=40000 + i,
                dst_port=22,
                protocol="TCP",
                start_time=3000.0 + i * 5.0,
                end_time=3000.0 + i * 5.0 + 0.5,
                total_bytes=500,
                total_packets=10,
            ))
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) == 0

    def test_syn_burst_detected(self):
        """SYN packet burst should trigger based on packets."""
        packets = []
        for i in range(15):
            packets.append(make_tcp_packet(
                src_ip="10.0.0.77",
                dst_ip="192.168.1.1",
                dst_port=22,
                timestamp=4000.0 + i * 0.2,
                tcp_flags="SYN",
            ))
        anomalies = self.detector.detect([], packets)
        assert len(anomalies) >= 1
        assert anomalies[0].details.get("syn_count", 0) >= 15


# ---------------------------------------------------------------------------
# Tests: Exfil Detector
# ---------------------------------------------------------------------------

class TestExfilDetector:
    def setup_method(self):
        self.detector = ExfilDetector()

    def test_large_outbound_flow_detected(self):
        """Large outbound flows should be detected."""
        # Need to set bytes_src_to_dst explicitly (Flow doesn't auto-populate it)
        # Also src_ip must be internal (private) and dst_ip external for is_outbound
        flow = Flow(
            src_ip="10.0.0.10",
            dst_ip="203.0.113.200",
            src_port=40000,
            dst_port=443,
            protocol="TCP",
            start_time=1000.0,
            end_time=1010.0,
            total_bytes=2_000_000,
            total_packets=100,
            bytes_src_to_dst=2_000_000,  # All bytes are outbound
            bytes_dst_to_src=5_000,
        )
        flows = [flow]
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) >= 1
        assert "exfil" in anomalies[0].detector
        assert "MB" in anomalies[0].details.get("bytes_formatted", "")

    def test_small_flow_not_flagged(self):
        """Small flows should not trigger."""
        flows = [
            make_flow(total_bytes=5000),
        ]
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) == 0

    def test_balanced_ratio_not_flagged(self):
        """Flows with balanced send/recv should not be flagged as unbalanced."""
        flows = [
            Flow(
                src_ip="10.0.0.10",
                dst_ip="203.0.113.200",
                src_port=40000,
                dst_port=443,
                protocol="TCP",
                start_time=1000.0,
                end_time=1005.0,
                total_bytes=200_000,
                total_packets=20,
                bytes_src_to_dst=100_000,
                bytes_dst_to_src=100_000,
            )
        ]
        anomalies = self.detector.detect(flows, [])
        ratio_anomalies = [a for a in anomalies if "ratio" in a.title.lower()]
        assert len(ratio_anomalies) == 0

    def test_format_bytes(self):
        """Byte formatting should be correct."""
        assert self.detector._format_bytes(500) == "500 B"
        assert self.detector._format_bytes(1500) == "1.5 KB"
        assert self.detector._format_bytes(2_500_000) == "2.5 MB"
        assert self.detector._format_bytes(2_000_000_000) == "2.0 GB"


# ---------------------------------------------------------------------------
# Tests: Flow Builder
# ---------------------------------------------------------------------------

class TestFlowBuilder:
    def setup_method(self):
        self.builder = FlowBuilder()

    def test_build_flows_from_packets(self):
        packets = [
            make_tcp_packet(src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=40000, dst_port=80),
            make_tcp_packet(src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=40000, dst_port=80),
            make_tcp_packet(src_ip="2.2.2.2", dst_ip="1.1.1.1", src_port=80, dst_port=40000),  # Response
        ]
        flows = self.builder.build(packets)
        assert len(flows) == 1  # Same 5-tuple
        assert flows[0].total_packets == 3

    def test_multiple_flows(self):
        packets = [
            make_tcp_packet(src_ip="1.1.1.1", dst_ip="2.2.2.2", dst_port=80),
            make_tcp_packet(src_ip="1.1.1.1", dst_ip="3.3.3.3", dst_port=443),
        ]
        flows = self.builder.build(packets)
        assert len(flows) == 2

    def test_empty_packets(self):
        flows = self.builder.build([])
        assert len(flows) == 0


# ---------------------------------------------------------------------------
# Tests: Analyzer
# ---------------------------------------------------------------------------

class TestAnalyzer:
    def test_analyzer_initialization(self):
        """Analyzer should detect and load all registered detectors."""
        analyzer = Analyzer()
        assert len(analyzer.detectors) >= 5  # All 5 detectors
        assert "port_scan" in analyzer.detectors
        assert "dns_tunnel" in analyzer.detectors
        assert "beacon" in analyzer.detectors
        assert "brute_force" in analyzer.detectors
        assert "exfil" in analyzer.detectors

    def test_analyzer_with_specific_detectors(self):
        """Analyzer should run only specified detectors."""
        analyzer = Analyzer(detector_names=["port_scan", "beacon"])
        assert len(analyzer.detectors) == 2
        assert "port_scan" in analyzer.detectors
        assert "beacon" in analyzer.detectors
        assert "dns_tunnel" not in analyzer.detectors

    def test_analyze_packets_detects_scan(self):
        """End-to-end: analyzer should detect SYN scan from packets."""
        packets = []
        for port in range(1, 15):
            packets.append(make_tcp_packet(
                src_ip="10.0.0.5", dst_ip="192.168.1.1",
                dst_port=port, timestamp=1000.0 + port * 0.1,
                tcp_flags="SYN",
            ))
        analyzer = Analyzer()
        result = analyzer.analyze_packets(packets)
        assert result.total_packets == 14
        assert len(result.flows) >= 1
        assert len(result.anomalies) >= 1
        assert any(a.detector == "port_scan" for a in result.anomalies)

    def test_analyze_packets_no_anomalies(self):
        """Normal traffic should produce no anomalies."""
        packets = [
            make_tcp_packet(src_ip="10.0.0.1", dst_ip="192.168.1.1", dst_port=443,
                           tcp_flags="SYN,ACK", timestamp=1000.0),
            make_tcp_packet(src_ip="192.168.1.1", dst_ip="10.0.0.1", src_port=443, dst_port=40000,
                           tcp_flags="SYN,ACK", timestamp=1000.1),
        ]
        analyzer = Analyzer()
        result = analyzer.analyze_packets(packets)
        assert len(result.anomalies) == 0

    def test_analyze_packets_empty(self):
        """Empty packets should produce empty result."""
        analyzer = Analyzer()
        result = analyzer.analyze_packets([])
        assert result.total_packets == 0
        assert len(result.anomalies) == 0

    def test_result_to_dict(self):
        """AnalysisResult.to_dict() should be JSON-serializable."""
        import json
        result = Analyzer().analyze_packets([])
        d = result.to_dict()
        json.dumps(d)  # Should not raise
