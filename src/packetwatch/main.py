"""PacketWatch CLI - Network Traffic Analyzer & Anomaly Detector."""

import argparse
import json
import sys
from pathlib import Path

from packetwatch import __version__, __description__
from packetwatch.models import Anomaly, AnomalySeverity, Flow, AnalysisResult

# Severity mapping for JSON reconstruction
_SEVERITY_MAP = {
    "LOW": AnomalySeverity.LOW,
    "MEDIUM": AnomalySeverity.MEDIUM,
    "HIGH": AnomalySeverity.HIGH,
    "CRITICAL": AnomalySeverity.CRITICAL,
}


def cmd_info(args: argparse.Namespace) -> int:
    """Display PCAP file info (packets, protocols, duration)."""
    from packetwatch.reader import PcapReader

    reader = PcapReader()
    packets = reader.read_pcap(args.pcap)
    if not packets:
        print("[!] No packets found in PCAP file.")
        return 1

    print(f"[+] Loaded {len(packets)} packets from {args.pcap}")
    print(f"    First packet: {packets[0].timestamp}")
    print(f"    Last packet:  {packets[-1].timestamp}")
    duration = packets[-1].timestamp - packets[0].timestamp
    print(f"    Duration:     {duration:.2f}s")

    protocols = set()
    for pkt in packets:
        protocols.add(pkt.protocol)
    print(f"    Protocols:    {', '.join(sorted(protocols))}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    """Analyze PCAP file for anomalies."""
    from packetwatch.analyzer import Analyzer

    analyzer = Analyzer()

    # Select specific detectors if requested
    if args.detectors:
        detector_list = [d.strip() for d in args.detectors.split(",")]
        analyzer = Analyzer(detector_names=detector_list)

    result = analyzer.analyze(args.pcap)

    if not result.packets:
        print(f"[!] No packets found or file could not be parsed: {args.pcap}")
        return 1

    # Print summary
    print(f"[+] Loaded {result.total_packets} packets from {args.pcap}")
    print(f"[+] Built {result.total_flows} flows")
    print(f"[+] Running {len(analyzer.detectors)} detectors...")
    print()

    # Print anomalies
    if result.anomalies:
        print(f"{'─' * 60}")
        for anom in result.anomalies:
            sev = str(anom.severity).upper()
            sev_icon = {"CRITICAL": "🔴", "HIGH": "🚨", "MEDIUM": "⚠️", "LOW": "🟢"}.get(sev, "▶️")
            print(f"{sev_icon} {sev:8s} | {anom.detector:12s} | {anom.description}")
        print(f"{'─' * 60}")
        print()

    print(f"Results: {len(result.anomalies)} anomalies detected")

    # Print verbose stats
    if args.verbose:
        print()
        print("PCAP Stats:")
        print(f"  Duration:    {result.duration:.2f}s")
        print(f"  Protocols:   {', '.join(result.stats.get('protocols', []))}")
        print(f"  Reader:      {result.stats.get('reader_backend', 'N/A')}")
        if result.anomalies:
            print()
            print("Anomaly Breakdown by Detector:")
            from collections import Counter
            counts = Counter(a.detector for a in result.anomalies)
            for detector, count in counts.most_common():
                print(f"  {detector}: {count}")

    # Generate reports if output directory specified
    if args.output:
        from packetwatch.reporter import Reporter

        reporter = Reporter(output_dir=args.output)

        # Determine formats
        formats = None
        if args.format:
            if args.format == "all":
                formats = ["html", "json", "terminal"]
            else:
                formats = [args.format]

        report_name = f"pw_analysis_{Path(args.pcap).stem}"
        paths = reporter.generate_all(result, report_name=report_name, formats=formats)

        print()
        print("[+] Reports generated:")
        for fmt, path in paths.items():
            print(f"    {fmt.upper():8s} → {path}")

    return 0


def cmd_list_detectors(args: argparse.Namespace) -> int:
    """List available detection modules."""
    from packetwatch.detectors import list_detectors

    detectors = list_detectors()
    if not detectors:
        print("[!] No detectors registered.")
        return 1

    print(f"[+] {len(detectors)} detectors available:\n")
    for name, info in detectors.items():
        print(f"  {name}")
        print(f"    Description: {info.get('description', 'N/A')}")
        print(f"    Severity:    {info.get('severity', 'N/A')}")
        print()
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    """Show detailed version and system information."""
    from packetwatch.reader import PcapReader

    reader = PcapReader()
    print(f"PacketWatch {__version__}")
    print(f"  Description: {__description__}")
    print(f"  Reader backend: {reader.backend}")
    print(f"  Python: {sys.version.split()[0]}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Generate reports from a cached JSON analysis file.

    Reads a JSON file produced by 'packetwatch analyze --output --format json'
    and regenerates HTML and/or terminal reports.
    """
    from packetwatch.reporter import Reporter

    json_path = Path(args.json_file)
    if not json_path.exists():
        print(f"[!] JSON file not found: {args.json_file}")
        return 1

    try:
        with open(json_path) as f:
            data = json.load(f)
    except (json.JSONDecodeError, IOError) as e:
        print(f"[!] Failed to read JSON file: {e}")
        return 1

    # Build output directory
    output_dir = args.output or str(json_path.parent)

    # Determine formats
    formats = None
    if args.format:
        if args.format == "all":
            formats = ["html", "json", "terminal"]
        else:
            formats = [args.format]

    # Create reporter and generate reports
    reporter = Reporter(output_dir=output_dir)

    report_name = f"pw_report_{json_path.stem.replace('pw_analysis_', '')}" if "pw_analysis_" in json_path.stem else f"pw_report_{json_path.stem}"

    # Build a lightweight result dict from JSON data
    result_dict = {
        "filepath": data.get("summary", {}).get("filepath", json_path.name),
        "total_packets": data.get("summary", {}).get("total_packets", 0),
        "total_flows": data.get("summary", {}).get("total_flows", 0),
        "total_anomalies": len(data.get("anomalies", [])),
        "duration": data.get("summary", {}).get("duration_seconds", 0),
        "start_time": data.get("summary", {}).get("start_time", 0),
        "end_time": data.get("summary", {}).get("end_time", 0),
        "stats": {
            "protocols": data.get("summary", {}).get("protocols", []),
            "reader_backend": data.get("summary", {}).get("reader_backend", "N/A"),
        },
    }

    # Reconstruct anomalies from JSON data
    anomalies = []
    for a in data.get("anomalies", []):
        sev_str = a.get("severity", "LOW").upper()
        anomalies.append(Anomaly(
            detector=a.get("detector", ""),
            severity=_SEVERITY_MAP.get(sev_str, AnomalySeverity.LOW),
            title=a.get("title", ""),
            description=a.get("description", ""),
            source_ip=a.get("source_ip", ""),
            destination_ip=a.get("destination_ip", ""),
            destination_port=a.get("destination_port", 0),
            score=a.get("score", 0),
            status=a.get("status", "open"),
            evidence=a.get("evidence", []),
            details=a.get("details", {}),
            mitre_technique=a.get("mitre_technique", ""),
            timestamp=a.get("timestamp", 0),
        ))

    # Reconstruct flows from JSON data
    flows = []
    for f_data in data.get("flows", []):
        flows.append(Flow(
            src_ip=f_data.get("src_ip", ""),
            dst_ip=f_data.get("dst_ip", ""),
            src_port=f_data.get("src_port", 0),
            dst_port=f_data.get("dst_port", 0),
            protocol=f_data.get("protocol", ""),
            start_time=f_data.get("start_time", 0),
            end_time=f_data.get("end_time", 0),
            total_bytes=f_data.get("total_bytes", 0),
            total_packets=f_data.get("total_packets", 0),
        ))

    result = AnalysisResult(
        filepath=result_dict["filepath"],
        packets=[],
        flows=flows,
        anomalies=anomalies,
        stats=result_dict["stats"],
        duration=result_dict["duration"],
        total_packets=result_dict["total_packets"],
        total_flows=result_dict["total_flows"],
        start_time=result_dict["start_time"],
        end_time=result_dict["end_time"],
    )

    paths = reporter.generate_all(result, report_name=report_name, formats=formats)

    print(f"[+] Loaded {len(anomalies)} anomalies from {json_path.name}")
    print()
    print("[+] Reports generated:")
    for fmt, path in paths.items():
        print(f"    {fmt.upper():8s} → {path}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="packetwatch",
        description="Network Traffic Analyzer & Anomaly Detector",
        epilog="Part of the SOC Portfolio — detect, respond, hunt.",
    )
    parser.add_argument("--version", action="version", version=f"packetwatch {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # info
    info_parser = subparsers.add_parser("info", help="Show PCAP file info")
    info_parser.add_argument("pcap", type=str, help="Path to PCAP file")
    info_parser.set_defaults(func=cmd_info)

    # analyze
    analyze_parser = subparsers.add_parser("analyze", help="Analyze PCAP for anomalies")
    analyze_parser.add_argument("pcap", type=str, help="Path to PCAP file")
    analyze_parser.add_argument("--output", "-o", type=str, default=None,
                                help="Output directory for reports (generates HTML/JSON/terminal)")
    analyze_parser.add_argument("--format", "-f", type=str, default="all",
                                choices=["html", "json", "terminal", "all"],
                                help="Report format (default: all)")
    analyze_parser.add_argument("--detectors", type=str, default=None,
                                help="Comma-separated list of detectors to run (default: all)")
    analyze_parser.add_argument("-v", "--verbose", action="store_true",
                                help="Verbose output with per-detector breakdown")
    analyze_parser.set_defaults(func=cmd_analyze)

    # list-detectors
    list_parser = subparsers.add_parser("list-detectors", help="List available detection modules")
    list_parser.set_defaults(func=cmd_list_detectors)

    # version
    version_parser = subparsers.add_parser("version", help="Show detailed version information")
    version_parser.set_defaults(func=cmd_version)

    # report
    report_parser = subparsers.add_parser("report", help="Generate reports from cached JSON analysis")
    report_parser.add_argument("json_file", type=str, help="Path to JSON analysis file")
    report_parser.add_argument("--output", "-o", type=str, default=None,
                                help="Output directory for reports (default: same as JSON file)")
    report_parser.add_argument("--format", "-f", type=str, default="all",
                                choices=["html", "json", "terminal", "all"],
                                help="Report format (default: all)")
    report_parser.set_defaults(func=cmd_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Main entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
