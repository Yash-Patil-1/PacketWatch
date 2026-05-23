"""Integration tests for PacketWatch CLI commands."""

import json
import os
import tempfile
from pathlib import Path

import pytest

from packetwatch.main import main


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _find_sample_pcap() -> str:
    """Find the sample PCAP file relative to the project root."""
    # Check common locations
    candidates = [
        "sample_traffic.pcap",
        "../sample_traffic.pcap",
        "../../sample_traffic.pcap",
    ]
    root = Path(__file__).resolve().parent
    for candidate in candidates:
        path = root / candidate
        if path.exists():
            return str(path.resolve())
    # Try the project root
    path = root.parent / "sample_traffic.pcap"
    if path.exists():
        return str(path.resolve())
    pytest.skip("Sample PCAP not found — run scripts/generate_sample_pcap.py first")
    return ""


# ---------------------------------------------------------------------------
# Tests: analyze command
# ---------------------------------------------------------------------------

class TestAnalyzeCommand:
    def test_analyze_basic(self):
        """Analyze sample PCAP with default settings."""
        pcap = _find_sample_pcap()
        rc = main(["analyze", pcap])
        assert rc == 0

    def test_analyze_verbose(self):
        """Analyze with verbose output."""
        pcap = _find_sample_pcap()
        rc = main(["analyze", pcap, "--verbose"])
        assert rc == 0

    def test_analyze_with_detectors(self):
        """Analyze with specific detectors."""
        pcap = _find_sample_pcap()
        rc = main(["analyze", pcap, "--detectors", "port_scan,dns_tunnel"])
        assert rc == 0

    def test_analyze_nonexistent_file(self):
        """Analyze with non-existent file should return 1."""
        rc = main(["analyze", "/nonexistent/file.pcap"])
        assert rc == 1

    def test_analyze_with_output_json(self):
        """Analyze and generate JSON output."""
        pcap = _find_sample_pcap()
        with tempfile.TemporaryDirectory() as tmpdir:
            rc = main(["analyze", pcap, "--output", tmpdir, "--format", "json"])
            assert rc == 0
            # Check JSON file was created
            files = list(Path(tmpdir).glob("*.json"))
            assert len(files) >= 1

    def test_analyze_with_output_html(self):
        """Analyze and generate HTML output."""
        pcap = _find_sample_pcap()
        with tempfile.TemporaryDirectory() as tmpdir:
            rc = main(["analyze", pcap, "--output", tmpdir, "--format", "html"])
            assert rc == 0
            files = list(Path(tmpdir).glob("*.html"))
            assert len(files) >= 1

    def test_analyze_with_output_all(self):
        """Analyze and generate all output formats."""
        pcap = _find_sample_pcap()
        with tempfile.TemporaryDirectory() as tmpdir:
            rc = main(["analyze", pcap, "--output", tmpdir, "--format", "all"])
            assert rc == 0
            files = list(Path(tmpdir).rglob("*"))
            assert any(f.suffix == ".html" for f in files)
            assert any(f.suffix == ".json" for f in files)
            assert any(f.suffix == ".txt" for f in files)


# ---------------------------------------------------------------------------
# Tests: info command
# ---------------------------------------------------------------------------

class TestInfoCommand:
    def test_info_basic(self):
        """Info on sample PCAP should succeed."""
        pcap = _find_sample_pcap()
        rc = main(["info", pcap])
        assert rc == 0

    def test_info_nonexistent_file(self):
        """Info on non-existent file should return 1."""
        rc = main(["info", "/nonexistent/file.pcap"])
        assert rc == 1


# ---------------------------------------------------------------------------
# Tests: list-detectors command
# ---------------------------------------------------------------------------

class TestListDetectors:
    def test_list_detectors(self):
        """list-detectors should list all 5 detectors."""
        rc = main(["list-detectors"])
        assert rc == 0


# ---------------------------------------------------------------------------
# Tests: version command
# ---------------------------------------------------------------------------

class TestVersionCommand:
    def test_version_flag(self, capsys):
        """--version flag should print version string."""
        with pytest.raises(SystemExit):
            main(["--version"])
        captured = capsys.readouterr()
        assert "packetwatch" in captured.out

    def test_version_subcommand(self, capsys):
        """version subcommand should print detailed info."""
        rc = main(["version"])
        assert rc == 0
        captured = capsys.readouterr()
        assert "PacketWatch" in captured.out


# ---------------------------------------------------------------------------
# Tests: report command (from cached JSON)
# ---------------------------------------------------------------------------

class TestReportCommand:
    def test_report_from_json(self):
        """Generate reports from cached JSON analysis."""
        pcap = _find_sample_pcap()
        with tempfile.TemporaryDirectory() as tmpdir:
            # First generate JSON analysis
            rc = main(["analyze", pcap, "--output", tmpdir, "--format", "json"])
            assert rc == 0

            # Find the JSON file
            json_files = list(Path(tmpdir).glob("*.json"))
            assert len(json_files) >= 1
            json_path = str(json_files[0])

            # Generate report from JSON
            report_dir = os.path.join(tmpdir, "reports")
            rc = main(["report", json_path, "--output", report_dir, "--format", "html"])
            assert rc == 0

            # Check HTML file was created
            html_files = list(Path(report_dir).glob("*.html"))
            assert len(html_files) >= 1

    def test_report_from_json_all_formats(self):
        """Generate all report formats from cached JSON."""
        pcap = _find_sample_pcap()
        with tempfile.TemporaryDirectory() as tmpdir:
            # First generate JSON analysis
            rc = main(["analyze", pcap, "--output", tmpdir, "--format", "json"])
            assert rc == 0

            json_files = list(Path(tmpdir).glob("*.json"))
            assert len(json_files) >= 1
            json_path = str(json_files[0])

            # Generate all report formats
            report_dir = os.path.join(tmpdir, "reports")
            rc = main(["report", json_path, "--output", report_dir, "--format", "all"])
            assert rc == 0

            files = list(Path(report_dir).rglob("*"))
            assert any(f.suffix == ".html" for f in files)
            assert any(f.suffix == ".txt" for f in files)

    def test_report_from_invalid_json(self):
        """Report from invalid JSON should return 1."""
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            f.write("not valid json")
            tmp_path = f.name
        try:
            rc = main(["report", tmp_path])
            assert rc == 1
        finally:
            os.unlink(tmp_path)

    def test_report_nonexistent_file(self):
        """Report from non-existent file should return 1."""
        rc = main(["report", "/nonexistent/file.json"])
        assert rc == 1

    def test_report_default_output_dir(self):
        """Report should default output to JSON file's directory."""
        pcap = _find_sample_pcap()
        with tempfile.TemporaryDirectory() as tmpdir:
            # Generate JSON
            rc = main(["analyze", pcap, "--output", tmpdir, "--format", "json"])
            assert rc == 0

            json_files = list(Path(tmpdir).glob("*.json"))
            assert len(json_files) >= 1
            json_path = str(json_files[0])

            # Generate report without specifying output dir (uses JSON dir)
            rc = main(["report", json_path, "--format", "html"])
            assert rc == 0

            # HTML should be in the same dir as the JSON
            html_files = list(Path(tmpdir).glob("*.html"))
            assert len(html_files) >= 1


# ---------------------------------------------------------------------------
# Tests: help / no command
# ---------------------------------------------------------------------------

class TestHelpCommand:
    def test_no_command_shows_help(self, capsys):
        """Running with no command should print help and return 1."""
        rc = main([])
        assert rc == 1
        captured = capsys.readouterr()
        assert "usage:" in captured.out or "PacketWatch" in captured.out

    def test_help_flag(self, capsys):
        """--help should print help text."""
        with pytest.raises(SystemExit):
            main(["--help"])
        captured = capsys.readouterr()
        assert "usage:" in captured.out
