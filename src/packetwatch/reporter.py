"""
PacketWatch - Reporter

Generates professional security analysis reports in multiple formats:
  - HTML with embedded matplotlib charts
  - JSON for machine processing / SIEM ingestion
  - Colorized terminal output
"""

import json
import os
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import matplotlib
matplotlib.use("Agg")  # Non-interactive backend for CLI use
import matplotlib.pyplot as plt

from jinja2 import Environment, FileSystemLoader

from .models import AnalysisResult, AnomalySeverity

# Severity colors for consistent styling
SEVERITY_COLORS = {
    "Critical": "#dc3545",
    "High": "#fd7e14",
    "Medium": "#ffc107",
    "Low": "#28a745",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

# Detector display names
DETECTOR_NAMES = {
    "port_scan": "Port Scan",
    "dns_tunnel": "DNS Tunnel",
    "beacon": "C2 Beacon",
    "brute_force": "Brute Force",
    "exfil": "Data Exfil",
}


class Reporter:
    """Generates PCAP analysis reports in HTML, JSON, and terminal formats."""

    def __init__(self, output_dir: str = "./reports"):
        """Initialize the reporter.

        Args:
            output_dir: Directory to save generated reports and charts.
        """
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def generate_all(
        self,
        result: AnalysisResult,
        report_name: Optional[str] = None,
        formats: Optional[list[str]] = None,
    ) -> dict[str, str]:
        """Generate all requested report formats.

        Args:
            result: The AnalysisResult to render.
            report_name: Optional base name for output files.
            formats: List of formats to generate ("html", "json", "terminal").
                     Defaults to all formats.

        Returns:
            Dict mapping format names to file paths.
        """
        if report_name is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            report_name = f"packetwatch_report_{timestamp}"

        if formats is None:
            formats = ["html", "json", "terminal"]

        paths: dict[str, str] = {}

        if "html" in formats:
            html_path = self.generate_html(result, report_name)
            if html_path:
                paths["html"] = html_path

        if "json" in formats:
            json_path = self.generate_json(result, report_name)
            if json_path:
                paths["json"] = json_path

        if "terminal" in formats:
            terminal_path = self.generate_terminal(result, report_name)
            if terminal_path:
                paths["terminal"] = terminal_path

        return paths

    def generate_html(
        self,
        result: AnalysisResult,
        report_name: str = "packetwatch_report",
    ) -> Optional[str]:
        """Generate an HTML report with embedded charts.

        Args:
            result: The AnalysisResult to render.
            report_name: Base name for the output file.

        Returns:
            Path to the generated HTML file, or None on failure.
        """
        try:
            # Generate charts
            chart_dir = os.path.join(self.output_dir, "charts")
            charts = self._generate_charts(result, chart_dir)

            # Relative paths for HTML portability
            rel_charts: dict[str, str] = {}
            for key, path in charts.items():
                rel_charts[key] = os.path.relpath(path, self.output_dir)

            # Load Jinja2 template
            template_dir = os.path.join(os.path.dirname(__file__), "templates")
            env = Environment(loader=FileSystemLoader(template_dir))
            template = env.get_template("report.html")

            # Build template context
            severity_counts = self._count_severities(result.anomalies)
            detector_counts = self._count_detectors(result.anomalies)
            top_source_ips = self._top_ips(result.anomalies, key="source_ip")
            top_dest_ips = self._top_ips(result.anomalies, key="destination_ip")

            # Format duration nicely
            duration_str = self._format_duration(result.duration)

            context = {
                "report_title": "PacketWatch — Network Traffic Analysis Report",
                "filename": Path(result.filepath).name if result.filepath else "N/A",
                "analysis_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "total_packets": result.total_packets,
                "total_flows": result.total_flows,
                "total_anomalies": len(result.anomalies),
                "duration_seconds": result.duration,
                "duration_str": duration_str,
                "start_time": datetime.fromtimestamp(result.start_time).strftime("%H:%M:%S") if result.start_time else "N/A",
                "end_time": datetime.fromtimestamp(result.end_time).strftime("%H:%M:%S") if result.end_time else "N/A",
                "stats": result.stats,
                "severity_counts": severity_counts,
                "detector_counts": detector_counts,
                "top_source_ips": top_source_ips,
                "top_dest_ips": top_dest_ips,
                "anomalies": result.anomalies,
                "charts": rel_charts,
                "severity_colors": SEVERITY_COLORS,
                "severity_order": SEVERITY_ORDER,
                "detector_names": DETECTOR_NAMES,
                "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }

            html_content = template.render(**context)

            output_path = os.path.join(self.output_dir, f"{report_name}.html")
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)

            return output_path

        except Exception as e:
            print(f"Warning: HTML report generation failed: {e}")
            return None

    def generate_json(
        self,
        result: AnalysisResult,
        report_name: str = "packetwatch_report",
    ) -> Optional[str]:
        """Generate a JSON report.

        Args:
            result: The AnalysisResult to serialize.
            report_name: Base name for the output file.

        Returns:
            Path to the generated JSON file, or None on failure.
        """
        try:
            data = {
                "report_metadata": {
                    "tool": "PacketWatch",
                    "version": "1.0.0",
                    "analysis_time": datetime.now().isoformat(),
                },
                "summary": {
                    "filepath": result.filepath,
                    "total_packets": result.total_packets,
                    "total_flows": result.total_flows,
                    "total_anomalies": len(result.anomalies),
                    "duration_seconds": round(result.duration, 2),
                    "start_time": result.start_time,
                    "end_time": result.end_time,
                    "protocols": list(result.stats.get("protocols", [])),
                    "reader_backend": result.stats.get("reader_backend", "N/A"),
                },
                "severity_breakdown": self._count_severities(result.anomalies),
                "detector_breakdown": self._count_detectors(result.anomalies),
                "anomalies": [a.to_dict() for a in result.anomalies],
                "flows": [f.to_dict() for f in result.flows],
                "generated_at": datetime.now().isoformat(),
            }

            output_path = os.path.join(self.output_dir, f"{report_name}.json")
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)

            return output_path

        except Exception as e:
            print(f"Warning: JSON report generation failed: {e}")
            return None

    def generate_terminal(
        self,
        result: AnalysisResult,
        report_name: str = "packetwatch_report",
        print_output: bool = False,
    ) -> Optional[str]:
        """Generate a colorized terminal-friendly text report.

        Args:
            result: The AnalysisResult to render.
            report_name: Base name for the output file.
            print_output: If True, also print the report to stdout.

        Returns:
            Path to the generated text file, or None on failure.
        """
        try:
            lines: list[str] = []

            # Header
            lines.append("=" * 70)
            lines.append("  PACKETWATCH — Network Traffic Analysis Report")
            lines.append("=" * 70)
            lines.append("")
            lines.append(f"  File:         {result.filepath or 'N/A'}")
            lines.append(f"  Packets:      {result.total_packets}")
            lines.append(f"  Flows:        {result.total_flows}")
            lines.append(f"  Anomalies:    {len(result.anomalies)}")
            lines.append(f"  Duration:     {self._format_duration(result.duration)}")
            if result.stats.get("protocols"):
                lines.append(f"  Protocols:    {', '.join(result.stats['protocols'])}")
            lines.append("")

            # Severity breakdown
            lines.append("-" * 70)
            lines.append("  SEVERITY BREAKDOWN")
            lines.append("-" * 70)
            severity_counts = self._count_severities(result.anomalies)
            total_sev = sum(severity_counts.values()) or 1
            for sev in SEVERITY_ORDER:
                count = severity_counts.get(sev, 0)
                bar_len = int((count / total_sev) * 30) if total_sev else 0
                bar = "#" * bar_len
                lines.append(f"  {sev:<10} {count:>4}  {bar}")
            lines.append("")

            # Detector breakdown
            lines.append("-" * 70)
            lines.append("  ANOMALIES BY DETECTOR")
            lines.append("-" * 70)
            detector_counts = self._count_detectors(result.anomalies)
            for detector, count in sorted(detector_counts.items(), key=lambda x: -x[1]):
                name = DETECTOR_NAMES.get(detector, detector)
                lines.append(f"  {name:<20} {count}")
            lines.append("")

            # Top source IPs
            top_source = self._top_ips(result.anomalies, key="source_ip")
            if top_source:
                lines.append("-" * 70)
                lines.append("  TOP SOURCE IPs")
                lines.append("-" * 70)
                for entry in top_source[:5]:
                    lines.append(f"  {entry['ip']:<20} {entry['count']} anomalies")
                lines.append("")

            # Anomaly details
            lines.append("-" * 70)
            lines.append("  ANOMALY DETAILS")
            lines.append("-" * 70)
            if result.anomalies:
                for i, anom in enumerate(result.anomalies, 1):
                    sev = str(anom.severity).upper()
                    sev_icon = {"CRITICAL": "🔴", "HIGH": "🚨", "MEDIUM": "⚠️", "LOW": "🟢"}.get(sev, "▶️")
                    lines.append(f"")
                    lines.append(f"  [{i}] {sev_icon} {sev} | {anom.detector}")
                    lines.append(f"      Title:       {anom.title}")
                    lines.append(f"      Description: {anom.description[:120]}")
                    if anom.source_ip:
                        lines.append(f"      Source IP:   {anom.source_ip}")
                    if anom.destination_ip:
                        lines.append(f"      Dest IP:     {anom.destination_ip}")
                    if anom.destination_port:
                        lines.append(f"      Dest Port:   {anom.destination_port}")
                    lines.append(f"      Score:       {anom.score}/100")
                    if anom.mitre_technique:
                        lines.append(f"      MITRE:       {anom.mitre_technique}")
            else:
                lines.append(f"  No anomalies detected — traffic appears clean.")
            lines.append("")

            # Flow summary
            if result.flows:
                lines.append("-" * 70)
                lines.append("  FLOW SUMMARY")
                lines.append("-" * 70)
                lines.append(f"  Total flows: {len(result.flows)}")
                if result.flows:
                    total_bytes = sum(f.total_bytes for f in result.flows)
                    lines.append(f"  Total bytes: {self._format_bytes(total_bytes)}")
                lines.append("")

            lines.append("=" * 70)
            lines.append(f"  Report generated at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            lines.append("=" * 70)

            content = "\n".join(lines)

            output_path = os.path.join(self.output_dir, f"{report_name}.txt")
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)

            if print_output:
                print(content)

            return output_path

        except Exception as e:
            print(f"Warning: Terminal report generation failed: {e}")
            return None

    def _generate_charts(
        self,
        result: AnalysisResult,
        chart_dir: str,
    ) -> dict[str, str]:
        """Generate matplotlib charts for the report.

        Args:
            result: The AnalysisResult with anomaly data.
            chart_dir: Directory to save chart images.

        Returns:
            Dict mapping chart names to file paths.
        """
        os.makedirs(chart_dir, exist_ok=True)
        charts: dict[str, str] = {}

        severity_counts = self._count_severities(result.anomalies)
        detector_counts = self._count_detectors(result.anomalies)

        if not result.anomalies:
            return charts

        # Style configuration
        try:
            plt.style.use("seaborn-v0_8-darkgrid")
        except OSError:
            try:
                plt.style.use("seaborn-darkgrid")
            except OSError:
                plt.style.use("default")

        # 1. Severity Distribution Pie Chart
        if severity_counts:
            fig, ax = plt.subplots(figsize=(8, 6))
            labels = []
            sizes = []
            colors = []
            explode = []

            for sev in SEVERITY_ORDER:
                if sev in severity_counts:
                    labels.append(sev)
                    sizes.append(severity_counts[sev])
                    colors.append(SEVERITY_COLORS.get(sev, "#6c757d"))
                    explode.append(0.05 if sev == "Critical" else 0.02)

            if sizes:
                wedges, texts, autotexts = ax.pie(
                    sizes,
                    labels=labels,
                    colors=colors,
                    autopct="%1.1f%%",
                    startangle=140,
                    explode=explode,
                    shadow=True,
                    textprops={"fontsize": 12, "fontweight": "bold"},
                )
                for autotext in autotexts:
                    autotext.set_color("white")
                    autotext.set_fontweight("bold")

                ax.set_title("Anomaly Severity Distribution", fontsize=14, fontweight="bold", pad=20)
                plt.tight_layout()

                chart_path = os.path.join(chart_dir, "severity_pie.png")
                fig.savefig(chart_path, dpi=150, bbox_inches="tight")
                plt.close(fig)
                charts["severity_pie"] = chart_path

        # 2. Anomaly Type Bar Chart
        if detector_counts:
            fig, ax = plt.subplots(figsize=(10, 6))

            detectors = sorted(detector_counts.items(), key=lambda x: x[1], reverse=True)
            detector_labels = [DETECTOR_NAMES.get(d[0], d[0]) for d in detectors]
            detector_counts_vals = [d[1] for d in detectors]

            bar_colors = ["#58a6ff", "#f97583", "#ffc107", "#28a745", "#fd7e14"][:len(detectors)]

            bars = ax.barh(detector_labels, detector_counts_vals, color=bar_colors, edgecolor="white", height=0.6)

            for bar, count in zip(bars, detector_counts_vals):
                ax.text(
                    bar.get_width() + 0.3,
                    bar.get_y() + bar.get_height() / 2,
                    str(count),
                    va="center",
                    fontsize=11,
                    fontweight="bold",
                )

            ax.set_xlabel("Anomaly Count", fontsize=12)
            ax.set_title("Anomalies by Detector Type", fontsize=14, fontweight="bold", pad=15)
            ax.set_xlim(0, max(detector_counts_vals) * 1.2 + 1)
            ax.invert_yaxis()
            plt.tight_layout()

            chart_path = os.path.join(chart_dir, "detector_breakdown.png")
            fig.savefig(chart_path, dpi=150, bbox_inches="tight")
            plt.close(fig)
            charts["detector_breakdown"] = chart_path

        # 3. Anomalies Timeline
        anomalies_with_ts = [a for a in result.anomalies if a.timestamp]
        if len(anomalies_with_ts) >= 2:
            fig, ax = plt.subplots(figsize=(10, 5))

            timestamps = [a.timestamp for a in anomalies_with_ts]
            severities = [str(a.severity).title() for a in anomalies_with_ts]
            y_positions = range(len(anomalies_with_ts))

            point_colors = [SEVERITY_COLORS.get(s, "#6c757d") for s in severities]
            scores = [(a.score or 1) * 2 + 20 for a in anomalies_with_ts]

            ax.scatter(timestamps, y_positions, c=point_colors, s=scores, alpha=0.7, edgecolors="white", linewidth=0.5)

            ax.set_yticks(y_positions)
            ax.set_yticklabels([f"{a.detector}" for a in anomalies_with_ts], fontsize=9)
            ax.set_xlabel("Time (seconds)", fontsize=12)
            ax.set_title("Anomaly Timeline", fontsize=14, fontweight="bold", pad=15)
            ax.grid(True, alpha=0.3)

            from matplotlib.patches import Patch
            unique_sevs = list(dict.fromkeys(severities))  # Preserve order
            legend_elements = [
                Patch(facecolor=SEVERITY_COLORS.get(s, "#6c757d"), label=s)
                for s in unique_sevs
            ]
            ax.legend(handles=legend_elements, loc="upper right", fontsize=10)

            plt.tight_layout()

            chart_path = os.path.join(chart_dir, "anomaly_timeline.png")
            fig.savefig(chart_path, dpi=150, bbox_inches="tight")
            plt.close(fig)
            charts["anomaly_timeline"] = chart_path

        return charts

    @staticmethod
    def _count_severities(anomalies: list) -> dict[str, int]:
        """Count anomalies by severity level."""
        counts: dict[str, int] = {}
        for a in anomalies:
            sev = str(a.severity).title()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    @staticmethod
    def _count_detectors(anomalies: list) -> dict[str, int]:
        """Count anomalies by detector type."""
        counts: dict[str, int] = {}
        for a in anomalies:
            counts[a.detector] = counts.get(a.detector, 0) + 1
        return counts

    @staticmethod
    def _top_ips(anomalies: list, key: str = "source_ip", limit: int = 10) -> list[dict]:
        """Get top IPs by anomaly count."""
        ips: dict[str, int] = {}
        for a in anomalies:
            ip = getattr(a, key, "") or ""
            if ip:
                ips[ip] = ips.get(ip, 0) + 1

        sorted_ips = sorted(ips.items(), key=lambda x: -x[1])
        return [{"ip": ip, "count": count} for ip, count in sorted_ips[:limit]]

    @staticmethod
    def _format_duration(seconds: float) -> str:
        """Format duration in human-readable format."""
        if seconds < 1:
            return f"{seconds * 1000:.0f}ms"
        elif seconds < 60:
            return f"{seconds:.2f}s"
        elif seconds < 3600:
            m, s = divmod(int(seconds), 60)
            return f"{m}m {s}s"
        else:
            h, remainder = divmod(int(seconds), 3600)
            m, s = divmod(remainder, 60)
            return f"{h}h {m}m {s}s"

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
