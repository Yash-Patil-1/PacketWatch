"""
PacketWatch - Data Models

Defines core data structures: Packet, Flow, Anomaly, AnalysisResult.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any, Optional


class AnomalySeverity(IntEnum):
    """Severity levels for anomalies (ordered by severity)."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.title()

    def to_dict(self) -> str:
        return self.name.upper()


class AnomalyStatus:
    """Status values for anomalies."""
    OPEN = "open"
    TRIAGED = "triaged"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


@dataclass
class Packet:
    """A single network packet with parsed fields."""

    timestamp: float = 0.0
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""  # TCP, UDP, ICMP, etc.
    length: int = 0
    tcp_flags: str = ""  # SYN, ACK, FIN, RST, etc.
    info: str = ""  # Human-readable summary

    # DNS-specific
    dns_query: str = ""
    dns_query_type: str = ""
    dns_response: str = ""

    # HTTP-specific
    http_method: str = ""
    http_host: str = ""
    http_uri: str = ""
    http_user_agent: str = ""

    flags: dict[str, Any] = field(default_factory=dict)  # Parsed flags eg {"SYN": True}

    # Raw
    raw: Any = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Packet":
        return cls(
            timestamp=data.get("timestamp", 0.0),
            src_ip=data.get("src_ip", ""),
            dst_ip=data.get("dst_ip", ""),
            src_port=data.get("src_port", 0),
            dst_port=data.get("dst_port", 0),
            protocol=data.get("protocol", ""),
            length=data.get("length", 0),
            tcp_flags=data.get("tcp_flags", ""),
            info=data.get("info", ""),
            dns_query=data.get("dns_query", ""),
            dns_query_type=data.get("dns_query_type", ""),
            dns_response=data.get("dns_response", ""),
            http_method=data.get("http_method", ""),
            http_host=data.get("http_host", ""),
            http_uri=data.get("http_uri", ""),
            http_user_agent=data.get("http_user_agent", ""),
            raw=data,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "tcp_flags": self.tcp_flags,
            "info": self.info,
            "dns_query": self.dns_query,
            "dns_query_type": self.dns_query_type,
            "dns_response": self.dns_response,
            "http_method": self.http_method,
            "http_host": self.http_host,
            "http_uri": self.http_uri,
            "http_user_agent": self.http_user_agent,
        }


@dataclass
class Flow:
    """A bidirectional network flow (conversation between two hosts)."""

    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""
    packets: list[Packet] = field(default_factory=list)

    start_time: float = 0.0
    end_time: float = 0.0
    total_bytes: int = 0
    total_packets: int = 0
    bytes_src_to_dst: int = 0
    bytes_dst_to_src: int = 0
    packet_times: list[float] = field(default_factory=list)  # Timestamps for timing analysis

    @classmethod
    def from_packets(cls, packets: list[Packet]) -> "Flow":
        """Create a flow from a list of packets (typically same 5-tuple)."""
        if not packets:
            return cls()

        first = packets[0]
        flow = cls(
            src_ip=first.src_ip,
            dst_ip=first.dst_ip,
            src_port=first.src_port,
            dst_port=first.dst_port,
            protocol=first.protocol,
        )
        for pkt in packets:
            flow.add_packet(pkt)
        return flow

    @property
    def packet_count(self) -> int:
        """Alias for total_packets."""
        return self.total_packets

    def add_packet(self, packet: Packet) -> None:
        """Add a packet to this flow."""
        self.packets.append(packet)
        self.total_packets += 1
        self.total_bytes += packet.length
        self.packet_times.append(packet.timestamp)

        if packet.src_ip == self.src_ip:
            self.bytes_src_to_dst += packet.length
        else:
            self.bytes_dst_to_src += packet.length

        if not self.start_time or packet.timestamp < self.start_time:
            self.start_time = packet.timestamp
        if not self.end_time or packet.timestamp > self.end_time:
            self.end_time = packet.timestamp

    @property
    def duration(self) -> float:
        """Flow duration in seconds (computed from timestamps)."""
        return self.end_time - self.start_time

    @property
    def is_outbound(self) -> bool:
        """Check if this flow is outbound (internal to external)."""
        private_prefixes = ("10.", "172.16.", "192.168.", "127.")
        is_src_private = self.src_ip.startswith(private_prefixes)
        is_dst_private = self.dst_ip.startswith(private_prefixes)
        return is_src_private and not is_dst_private

    @property
    def bps(self) -> float:
        """Bytes per second for this flow."""
        if self.duration > 0:
            return self.total_bytes / self.duration
        return 0.0

    @property
    def pps(self) -> float:
        """Packets per second for this flow."""
        if self.duration > 0:
            return self.total_packets / self.duration
        return 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.duration,
            "total_bytes": self.total_bytes,
            "total_packets": self.total_packets,
            "bytes_src_to_dst": self.bytes_src_to_dst,
            "bytes_dst_to_src": self.bytes_dst_to_src,
            "packet_count": len(self.packets),
        }


@dataclass
class Anomaly:
    """A detected anomaly with severity, evidence, and metadata."""

    detector: str = ""  # port_scan, dns_tunnel, beacon, brute_force, exfil
    severity: AnomalySeverity = AnomalySeverity.LOW
    title: str = ""
    description: str = ""
    source_ip: str = ""
    destination_ip: str = ""
    destination_port: int = 0
    score: float = 0.0  # Confidence score 0-100
    status: str = AnomalyStatus.OPEN
    evidence: list[dict] = field(default_factory=list)  # Packet-level evidence
    details: dict[str, Any] = field(default_factory=dict)
    mitre_technique: str = ""
    timestamp: float = 0.0

    def mark_triaged(self) -> None:
        """Mark this anomaly as triaged."""
        self.status = AnomalyStatus.TRIAGED

    def mark_false_positive(self) -> None:
        """Mark this anomaly as a false positive."""
        self.status = AnomalyStatus.FALSE_POSITIVE

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "severity": self.severity.to_dict() if isinstance(self.severity, AnomalySeverity) else str(self.severity),
            "title": self.title,
            "description": self.description,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "score": self.score,
            "status": self.status,
            "evidence": self.evidence[:10],  # Limit evidence in output
            "details": self.details,
            "mitre_technique": self.mitre_technique,
            "timestamp": self.timestamp,
        }


@dataclass
class AnalysisResult:
    """Result of a full PCAP analysis."""

    filepath: str = ""
    packets: list[Packet] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    anomalies: list[Anomaly] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    duration: float = 0.0
    total_packets: int = 0
    total_flows: int = 0
    start_time: float = 0.0
    end_time: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "filepath": self.filepath,
            "stats": self.stats,
            "duration": self.duration,
            "total_packets": self.total_packets,
            "total_flows": self.total_flows,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "anomalies": [a.to_dict() for a in self.anomalies],
            "flows": [f.to_dict() for f in self.flows],
        }
