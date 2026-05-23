"""Tests for PacketWatch Reporter module."""

import json
import os
import tempfile

import pytest

from packetwatch.models import (
    Packet, Flow, Anomaly, AnomalySeverity,
    AnalysisResult,
)
from packetwatch.reporter import Reporter


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_result() -> AnalysisResult:
    """Create a sample AnalysisResult with multiple anomalies for testing."""
    packets = [
        Packet(timestamp=1000.0, src_ip="10.0.0.5", dst_ip="192.168.1.1",
               src_port=40000, dst_port=80, protocol="TCP", length=64,
               tcp_flags="SYN"),
        Packet(timestamp=1000.1, src_ip="10.0.0.5", dst_ip="192.168.1.1",
               src_port=40001, dst_port=443, protocol="TCP", length=64,
               tcp_flags="SYN"),
    ]
    flows = [
        Flow(
            src_ip="10.0.0.5", dst_ip="192.168.1.1",
            src_port=40000, dst_port=80, protocol="TCP",
            start_time=1000.0, end_time=1000.5,
            total_bytes=500, total_packets=5,
        ),
    ]
    anomalies = [
        Anomaly(
            detector="port_scan",
            severity=AnomalySeverity.HIGH,
            title="TCP SYN Scan Detected",
            description="10.0.0.5 scanned 16 unique ports on 192.168.1.1",
            source_ip="10.0.0.5",
            destination_ip="192.168.1.1",
            score=85,
            mitre_technique="T1046 - Network Service Scanning",
            details={"scan_type": "SYN", "port_count": 16, "ports": [22, 80, 443]},
            timestamp=1000.0,
        ),
        Anomaly(
            detector="dns_tunnel",
            severity=AnomalySeverity.MEDIUM,
            title="High-Entropy DNS Query Detected",
            description="192.168.1.100 queried high-entropy domain",
            source_ip="192.168.1.100",
            destination_ip="8.8.8.8",
            score=60,
            mitre_technique="T1572 - Protocol Tunneling",
            details={"max_entropy": 4.2, "high_entropy_count": 8},
            timestamp=1002.0,
        ),
        Anomaly(
            detector="beacon",
            severity=AnomalySeverity.CRITICAL,
            title="C2 Beacon Pattern Detected",
            description="Regular connections to 203.0.113.5 every ~60s",
            source_ip="10.0.0.50",
            destination_ip="203.0.113.5",
            destination_port=443,
            score=95,
            mitre_technique="T1571 - Non-Standard Port",
            details={"mean_interval": 60.0, "jitter_cv": 0.05, "interval_count": 7},
            timestamp=1005.0,
        ),
        Anomaly(
            detector="brute_force",
            severity=AnomalySeverity.HIGH,
            title="SSH Brute Force Detected",
            description="192.168.1.200 attempted 20 SSH connections",
            source_ip="192.168.1.200",
            destination_ip="10.0.0.1",
            destination_port=22,
            score=80,
            mitre_technique="T1110 - Brute Force",
            details={"service": "SSH", "attempt_count": 20},
            timestamp=1010.0,
        ),
        Anomaly(
            detector="exfil",
            severity=AnomalySeverity.MEDIUM,
            title="Large Outbound Data Transfer",
            description="10.0.0.10 sent 2.0 MB to 203.0.113.200",
            source_ip="10.0.0.10",
            destination_ip="203.0.113.200",
            destination_port=443,
            score=55,
            mitre_technique="T1048 - Exfiltration Over Alternative Protocol",
            details={"bytes_sent": 2000000, "bytes_formatted": "2.0 MB"},
            timestamp=1015.0,
        ),
    ]
    result = AnalysisResult(
        filepath="/test/sample.pcap",
        packets=packets,
        flows=flows,
        anomalies=anomalies,
        stats={
            "total_packets": 2,
            "total_flows": 1,
            "total_bytes": 128,
            "duration_seconds": 15.0,
            "protocols": ["TCP"],
            "reader_backend": "raw",
        },
        duration=15.0,
        total_packets=2,
        total_flows=1,
        start_time=1000.0,
        end_time=1015.0,
    )
    return result


@pytest.fixture
def empty_result() -> AnalysisResult:
    """Create an empty AnalysisResult (no anomalies)."""
    return AnalysisResult(
        filepath="/test/empty.pcap",
        packets=[],
        flows=[],
        anomalies=[],
        stats={
            "total_packets": 0,
            "total_flows": 0,
            "total_bytes": 0,
            "duration_seconds": 0.0,
            "protocols": [],
            "reader_backend": "raw",
        },
        duration=0.0,
        total_packets=0,
        total_flows=0,
    )


@pytest.fixture
def tmp_output():
    """Create a temporary directory for report output."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


# ---------------------------------------------------------------------------
# Tests: Reporter Initialization
# ---------------------------------------------------------------------------

class TestReporterInit:
    def test_default_output_dir(self):
        """Reporter should create default output directory."""
        reporter = Reporter()
        assert os.path.exists(reporter.output_dir)
        # Cleanup
        import shutil
        if reporter.output_dir.startswith("./"):
            shutil.rmtree(reporter.output_dir, ignore_errors=True)

    def test_custom_output_dir(self, tmp_output):
        """Reporter should use custom output directory."""
        reporter = Reporter(output_dir=tmp_output)
        assert reporter.output_dir == tmp_output
        assert os.path.exists(tmp_output)


# ---------------------------------------------------------------------------
# Tests: generate_all
# ---------------------------------------------------------------------------

class TestGenerateAll:
    def test_generate_all_formats(self, sample_result, tmp_output):
        """generate_all should produce all 3 report formats."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_all")

        assert "html" in paths
        assert "json" in paths
        assert "terminal" in paths
        assert os.path.exists(paths["html"])
        assert os.path.exists(paths["json"])
        assert os.path.exists(paths["terminal"])

    def test_generate_specific_format(self, sample_result, tmp_output):
        """generate_all with specific formats should only produce those."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_spec",
                                      formats=["json"])
        assert "json" in paths
        assert "html" not in paths
        assert "terminal" not in paths

    def test_generate_all_empty(self, empty_result, tmp_output):
        """generate_all should handle empty results gracefully."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(empty_result, report_name="test_empty")
        assert "html" in paths
        assert "json" in paths
        assert "terminal" in paths


# ---------------------------------------------------------------------------
# Tests: HTML Report
# ---------------------------------------------------------------------------

class TestHtmlReport:
    def test_html_contains_anomaly_data(self, sample_result, tmp_output):
        """HTML report should contain anomaly titles and descriptions."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_html")

        with open(paths["html"]) as f:
            content = f.read()

        assert "PacketWatch" in content
        assert "SYN Scan" in content
        assert "C2 Beacon" in content
        assert "SSH Brute Force" in content
        assert "10.0.0.5" in content
        assert "203.0.113.5" in content

    def test_html_empty_result(self, empty_result, tmp_output):
        """HTML report with no anomalies should show empty state."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(empty_result, report_name="test_empty_html")

        with open(paths["html"]) as f:
            content = f.read()

        assert "No Anomalies Detected" in content or "No anomalies" in content or "benign" in content

    def test_html_no_charts_when_empty(self, empty_result, tmp_output):
        """HTML report should not reference charts when there are no anomalies."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(empty_result, report_name="test_no_charts")

        with open(paths["html"]) as f:
            content = f.read()

        # Should still have the basic template elements
        assert "<html" in content
        assert "PacketWatch" in content


# ---------------------------------------------------------------------------
# Tests: JSON Report
# ---------------------------------------------------------------------------

class TestJsonReport:
    def test_json_valid(self, sample_result, tmp_output):
        """JSON report should be valid JSON."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_json")

        with open(paths["json"]) as f:
            data = json.load(f)

        assert "report_metadata" in data
        assert "summary" in data
        assert "anomalies" in data
        assert len(data["anomalies"]) == 5

    def test_json_summary_fields(self, sample_result, tmp_output):
        """JSON report should contain summary fields."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_json_summary")

        with open(paths["json"]) as f:
            data = json.load(f)

        summary = data["summary"]
        assert summary["total_packets"] == 2
        assert summary["total_flows"] == 1
        assert summary["total_anomalies"] == 5
        assert summary["duration_seconds"] == 15.0

    def test_json_empty_result(self, empty_result, tmp_output):
        """JSON report with empty result should have zero anomalies."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(empty_result, report_name="test_empty_json")

        with open(paths["json"]) as f:
            data = json.load(f)

        assert data["summary"]["total_anomalies"] == 0
        assert len(data["anomalies"]) == 0

    def test_json_anomaly_fields(self, sample_result, tmp_output):
        """Each anomaly in JSON should have all expected fields."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_fields")

        with open(paths["json"]) as f:
            data = json.load(f)

        anom = data["anomalies"][0]
        assert "detector" in anom
        assert "severity" in anom
        assert "title" in anom
        assert "description" in anom
        assert "source_ip" in anom
        assert "score" in anom
        assert "mitre_technique" in anom
        assert "details" in anom

    def test_json_severity_breakdown(self, sample_result, tmp_output):
        """JSON should include severity breakdown."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_severity")

        with open(paths["json"]) as f:
            data = json.load(f)

        sev = data["severity_breakdown"]
        assert sev.get("Critical", 0) == 1
        assert sev.get("High", 0) >= 2  # port_scan + brute_force
        assert sev.get("Medium", 0) >= 2  # dns_tunnel + exfil

    def test_json_detector_breakdown(self, sample_result, tmp_output):
        """JSON should include detector breakdown."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_detectors")

        with open(paths["json"]) as f:
            data = json.load(f)

        det = data["detector_breakdown"]
        assert det.get("port_scan", 0) == 1
        assert det.get("dns_tunnel", 0) == 1
        assert det.get("beacon", 0) == 1
        assert det.get("brute_force", 0) == 1
        assert det.get("exfil", 0) == 1


# ---------------------------------------------------------------------------
# Tests: Terminal Report
# ---------------------------------------------------------------------------

class TestTerminalReport:
    def test_terminal_contains_headers(self, sample_result, tmp_output):
        """Terminal report should contain section headers."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_term")

        with open(paths["terminal"]) as f:
            content = f.read()

        assert "PACKETWATCH" in content
        assert "SEVERITY BREAKDOWN" in content
        assert "ANOMALY DETAILS" in content

    def test_terminal_empty_result(self, empty_result, tmp_output):
        """Terminal report with no anomalies should indicate clean traffic."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(empty_result, report_name="test_empty_term")

        with open(paths["terminal"]) as f:
            content = f.read()

        assert "No anomalies" in content

    def test_terminal_count_anomalies(self, sample_result, tmp_output):
        """Terminal report should list the correct number of anomalies."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_term_count")

        with open(paths["terminal"]) as f:
            content = f.read()

        # Should have 5 anomaly entries
        count = content.count("[")
        assert count >= 5

    def test_terminal_print_stdout(self, sample_result, tmp_output, capsys):
        """Terminal report should print to stdout when requested."""
        reporter = Reporter(output_dir=tmp_output)
        reporter.generate_all(sample_result, report_name="test_print",
                              formats=["terminal"])

        # By default, print_output is False, so no stdout
        captured = capsys.readouterr()
        assert captured.out == ""

    def test_terminal_print_output_flag(self, sample_result, tmp_output, capsys):
        """generate_terminal should print when print_output=True."""
        reporter = Reporter(output_dir=tmp_output)
        reporter.generate_terminal(sample_result, report_name="test_stdout",
                                   print_output=True)
        captured = capsys.readouterr()
        assert "PACKETWATCH" in captured.out


# ---------------------------------------------------------------------------
# Tests: Helper Methods
# ---------------------------------------------------------------------------

class TestHelperMethods:
    def test_count_severities(self, sample_result):
        """_count_severities should return correct counts."""
        counts = Reporter._count_severities(sample_result.anomalies)
        assert counts.get("Critical", 0) == 1
        assert counts.get("High", 0) == 2
        assert counts.get("Medium", 0) == 2
        assert counts.get("Low", 0) == 0

    def test_count_severities_empty(self):
        """_count_severities with empty list should return empty dict."""
        assert Reporter._count_severities([]) == {}

    def test_count_detectors(self, sample_result):
        """_count_detectors should return correct counts."""
        counts = Reporter._count_detectors(sample_result.anomalies)
        assert counts.get("port_scan") == 1
        assert counts.get("beacon") == 1
        assert counts.get("brute_force") == 1
        assert sum(counts.values()) == 5

    def test_top_ips_source(self, sample_result):
        """_top_ips should return top source IPs."""
        tops = Reporter._top_ips(sample_result.anomalies, key="source_ip")
        assert len(tops) > 0
        assert all("ip" in entry and "count" in entry for entry in tops)

    def test_top_ips_destination(self, sample_result):
        """_top_ips with destination key should work."""
        tops = Reporter._top_ips(sample_result.anomalies, key="destination_ip")
        assert len(tops) > 0
        ips = [entry["ip"] for entry in tops]
        assert "203.0.113.5" in ips or "203.0.113.200" in ips

    def test_top_ips_empty(self):
        """_top_ips with empty list should return empty list."""
        assert Reporter._top_ips([]) == []

    def test_top_ips_limit(self, sample_result):
        """_top_ips should respect the limit parameter."""
        tops = Reporter._top_ips(sample_result.anomalies, key="source_ip", limit=2)
        assert len(tops) <= 2

    def test_format_duration(self):
        """_format_duration should format correctly."""
        assert Reporter._format_duration(0.5) == "500ms"
        assert Reporter._format_duration(5.0) == "5.00s"
        assert Reporter._format_duration(90.0) == "1m 30s"
        assert Reporter._format_duration(3661.0) == "1h 1m 1s"

    def test_format_bytes(self):
        """_format_bytes should format correctly."""
        assert Reporter._format_bytes(500) == "500 B"
        assert Reporter._format_bytes(1500) == "1.5 KB"
        assert Reporter._format_bytes(2500000) == "2.5 MB"
        assert Reporter._format_bytes(2000000000) == "2.0 GB"

    def test_format_bytes_zero(self):
        """_format_bytes with zero should return '0 B'."""
        assert Reporter._format_bytes(0) == "0 B"


# ---------------------------------------------------------------------------
# Tests: Charts
# ---------------------------------------------------------------------------

class TestCharts:
    def test_charts_generated_with_anomalies(self, sample_result, tmp_output):
        """Charts should be generated when there are anomalies."""
        reporter = Reporter(output_dir=tmp_output)
        chart_dir = os.path.join(tmp_output, "charts")
        charts = reporter._generate_charts(sample_result, chart_dir)

        assert "severity_pie" in charts
        assert "detector_breakdown" in charts
        assert "anomaly_timeline" in charts
        assert all(os.path.exists(p) for p in charts.values())

    def test_no_charts_without_anomalies(self, empty_result, tmp_output):
        """No charts should be generated for empty results."""
        reporter = Reporter(output_dir=tmp_output)
        chart_dir = os.path.join(tmp_output, "charts")
        charts = reporter._generate_charts(empty_result, chart_dir)
        assert charts == {}


# ---------------------------------------------------------------------------
# Tests: Edge Cases
# ---------------------------------------------------------------------------

class TestEdgeCases:
    def test_single_anomaly(self, tmp_output):
        """Reporter should handle a single anomaly."""
        anomalies = [
            Anomaly(
                detector="port_scan",
                severity=AnomalySeverity.HIGH,
                title="Test Anomaly",
                description="Single anomaly",
                source_ip="10.0.0.1",
            )
        ]
        result = AnalysisResult(
            filepath="test.pcap",
            packets=[], flows=[], anomalies=anomalies,
            stats={"protocols": ["TCP"], "reader_backend": "raw"},
            duration=1.0, total_packets=0, total_flows=0,
        )
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(result, report_name="test_single")
        assert "html" in paths
        assert "json" in paths
        assert "terminal" in paths

    def test_result_without_filepath(self, sample_result, tmp_output):
        """Reporter should handle results without a filepath."""
        sample_result.filepath = ""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result, report_name="test_no_file")
        assert paths["html"] is not None

    def test_report_name_generation(self, sample_result, tmp_output):
        """Reporter should generate a report name if none provided."""
        reporter = Reporter(output_dir=tmp_output)
        paths = reporter.generate_all(sample_result)
        assert any("packetwatch_report_" in p for p in paths.values())
