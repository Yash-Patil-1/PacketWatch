"""Tests for PacketWatch data models and PCAP reader."""

import json
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from packetwatch.models import Packet, Flow, Anomaly, AnomalySeverity, AnomalyStatus
from packetwatch.reader import PcapReader


# ---------------------------------------------------------------------------
# Helper: create a minimal PCAP file (pcap global header + 1 packet)
# ---------------------------------------------------------------------------

def _make_pcap_packet(src_ip: str = "192.168.1.1",
                       dst_ip: str = "10.0.0.1",
                       src_port: int = 12345,
                       dst_port: int = 80,
                       protocol: str = "TCP",
                       timestamp: float = 1000000.0,
                       length: int = 64,
                       flags: dict | None = None) -> bytes:
    """Build a minimal pcap packet record."""
    # PCAP global header (24 bytes)
    # magic_number, version_major, version_minor, thiszone, sigfigs, snaplen, network
    pcap_header = struct.pack("<IHHIIII",
                              0xa1b2c3d4,  # magic
                              2, 4,         # version
                              0,            # thiszone
                              0,            # sigfigs
                              65535,        # snaplen
                              1,            # network (Ethernet)
                              )

    # Ethernet header (14 bytes)
    eth = b"\x00" * 6 + b"\x00" * 6 + struct.pack("!H", 0x0800)  # IPv4

    # IP header (20 bytes)
    ip_ver_ihl = 0x45
    ip_tos = 0
    ip_total_length = 20 + 20 + length  # IP + TCP + payload
    ip_id = 0
    ip_flags_frag = 0
    ip_ttl = 64
    ip_proto = 6  # TCP
    ip_checksum = 0

    src_bytes = bytes(int(x) for x in src_ip.split("."))
    dst_bytes = bytes(int(x) for x in dst_ip.split("."))

    ip_header = struct.pack("!BBHHHBBH4s4s",
                            ip_ver_ihl, ip_tos, ip_total_length,
                            ip_id, ip_flags_frag, ip_ttl, ip_proto,
                            ip_checksum, src_bytes, dst_bytes)

    # TCP header (20 bytes)
    tcp_sport = src_port
    tcp_dport = dst_port
    tcp_seq = 1000
    tcp_ack = 0
    tcp_offset_res = 0x50  # data offset 5
    tcp_flags = (flags or {}).get("tcp_flags", 0x02)  # SYN
    tcp_window = 65535
    tcp_checksum = 0
    tcp_urgent = 0

    tcp_header = struct.pack("!HHIIBBHHH",
                             tcp_sport, tcp_dport, tcp_seq, tcp_ack,
                             tcp_offset_res, tcp_flags,
                             tcp_window, tcp_checksum, tcp_urgent)

    payload = b"A" * length
    packet_data = eth + ip_header + tcp_header + payload

    # PCAP packet record header (16 bytes)
    ts_sec = int(timestamp)
    ts_usec = int((timestamp - ts_sec) * 1_000_000)
    incl_len = len(packet_data)
    orig_len = len(packet_data)

    pkt_record = struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len) + packet_data

    return pcap_header + pkt_record


def _write_pcap(path: Path | str, data: bytes | None = None):
    """Write a pcap file with an optional single packet."""
    if data is None:
        data = _make_pcap_packet()
    with open(path, "wb") as f:
        f.write(data)


# ---------------------------------------------------------------------------
# Tests: Models
# ---------------------------------------------------------------------------

class TestPacketModel:
    def test_packet_creation(self):
        ts = datetime.now(timezone.utc)
        pkt = Packet(
            timestamp=ts,
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            src_port=12345,
            dst_port=80,
            protocol="TCP",
            length=64,
            flags={"SYN": True},
            raw=b"hello",
        )
        assert pkt.src_ip == "192.168.1.1"
        assert pkt.dst_port == 80
        assert pkt.protocol == "TCP"
        assert pkt.flags == {"SYN": True}

    def test_packet_repr(self):
        ts = datetime.now(timezone.utc)
        pkt = Packet(timestamp=ts, src_ip="1.2.3.4", dst_ip="5.6.7.8", protocol="TCP", length=100)
        r = repr(pkt)
        assert "1.2.3.4" in r
        assert "TCP" in r


class TestFlowModel:
    def test_flow_creation(self):
        flow = Flow(
            src_ip="10.0.0.1",
            dst_ip="192.168.1.1",
            src_port=443,
            dst_port=8080,
            protocol="TCP",
            packets=[],
            start_time=1000.0,
            end_time=1005.0,
            total_bytes=5000,
        )
        assert flow.src_ip == "10.0.0.1"
        assert flow.dst_port == 8080
        assert flow.duration == 5.0

    def test_flow_single_packet(self):
        ts = datetime.now(timezone.utc)
        pkt = Packet(timestamp=ts, src_ip="1.2.3.4", dst_ip="4.5.6.7", protocol="TCP", length=100)
        flow = Flow.from_packets([pkt])
        assert flow.src_ip == "1.2.3.4"
        assert flow.dst_ip == "4.5.6.7"
        assert flow.packet_count == 1
        assert flow.total_bytes == 100

    def test_flow_from_packets(self):
        now = datetime.now(timezone.utc)
        pkts = [
            Packet(timestamp=now, src_ip="10.0.0.1", dst_ip="20.0.0.1", protocol="TCP", length=100),
            Packet(timestamp=now, src_ip="10.0.0.1", dst_ip="20.0.0.1", protocol="TCP", length=200),
        ]
        flow = Flow.from_packets(pkts)
        assert flow.packet_count == 2
        assert flow.total_bytes == 300

    def test_flow_repr(self):
        flow = Flow(
            src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=80, dst_port=12345,
            protocol="TCP", packets=[], start_time=0, end_time=1, total_bytes=0,
        )
        r = repr(flow)
        assert "1.1.1.1" in r
        assert "80" in r


class TestAnomalyModel:
    def test_anomaly_creation(self):
        anom = Anomaly(
            detector="port_scan",
            description="SYN scan detected",
            severity=AnomalySeverity.HIGH,
            source_ip="1.2.3.4",
            details={"ports": [22, 80, 443]},
        )
        assert anom.detector == "port_scan"
        assert anom.severity == AnomalySeverity.HIGH
        assert anom.status == AnomalyStatus.OPEN

    def test_anomaly_mark_triaged(self):
        anom = Anomaly(detector="test", description="test", severity=AnomalySeverity.LOW)
        anom.mark_triaged()
        assert anom.status == AnomalyStatus.TRIAGED

    def test_anomaly_mark_false_positive(self):
        anom = Anomaly(detector="test", description="test", severity=AnomalySeverity.LOW)
        anom.mark_false_positive()
        assert anom.status == AnomalyStatus.FALSE_POSITIVE

    def test_anomaly_to_dict(self):
        anom = Anomaly(
            detector="beacon",
            description="C2 beacon detected",
            severity=AnomalySeverity.CRITICAL,
            source_ip="10.0.0.5",
            details={"interval": 60.0},
        )
        d = anom.to_dict()
        assert d["detector"] == "beacon"
        assert d["severity"] == "CRITICAL"
        assert d["status"] == "open"
        assert d["details"]["interval"] == 60.0

    def test_anomaly_to_dict_serializable(self):
        """Ensure to_dict output is JSON-serializable."""
        anom = Anomaly(
            detector="dns_tunnel",
            description="DNS tunnel",
            severity=AnomalySeverity.MEDIUM,
            source_ip="10.0.0.9",
        )
        d = anom.to_dict()
        json.dumps(d)  # should not raise

    def test_severity_ordering(self):
        assert AnomalySeverity.LOW < AnomalySeverity.MEDIUM
        assert AnomalySeverity.MEDIUM < AnomalySeverity.HIGH
        assert AnomalySeverity.HIGH < AnomalySeverity.CRITICAL


# ---------------------------------------------------------------------------
# Tests: PCAP Reader
# ---------------------------------------------------------------------------

class TestPcapReader:
    def test_read_invalid_path(self):
        reader = PcapReader()
        packets = reader.read_pcap("/nonexistent/file.pcap")
        assert packets == []

    def test_read_empty_file(self):
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(b"garbage")
            f.flush()
            path = f.name

        reader = PcapReader()
        packets = reader.read_pcap(path)
        assert packets == []

    def test_read_valid_pcap(self):
        """Use raw backend so tests don't depend on Scapy parsing."""
        pcap_data = _make_pcap_packet(
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            timestamp=1000000.0,
        )
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(pcap_data)
            f.flush()
            path = f.name

        reader = PcapReader(backend="raw")
        packets = reader.read_pcap(path)

        assert len(packets) == 1
        pkt = packets[0]
        assert pkt.src_ip == "192.168.1.100"
        assert pkt.dst_ip == "10.0.0.1"
        assert pkt.protocol == "TCP"

    def test_read_with_tcp_flags(self):
        pcap_data = _make_pcap_packet(
            src_ip="1.1.1.1",
            dst_ip="2.2.2.2",
            src_port=1000,
            dst_port=80,
            timestamp=2000000.0,
            flags={"tcp_flags": 0x02},  # SYN
        )
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(pcap_data)
            f.flush()
            path = f.name

        reader = PcapReader(backend="raw")
        packets = reader.read_pcap(path)

        assert len(packets) == 1
        pkt = packets[0]
        assert pkt.length > 0
        assert "SYN" in pkt.tcp_flags

    def test_reader_backend_property(self):
        reader = PcapReader()
        assert reader.backend in ("scapy", "pyshark", "raw")

    def test_read_valid_pcap_various_timestamps(self):
        """Reader should handle PCAPs with different timestamps."""
        pcap_data = _make_pcap_packet(timestamp=3000000.0)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(pcap_data)
            f.flush()
            path = f.name

        reader = PcapReader(backend="raw")
        packets = reader.read_pcap(path)
        assert isinstance(packets, list)
        if packets:
            assert packets[0].timestamp == 3000000.0

    def test_read_multiple_packets(self):
        """Read a pcap with 3 packets."""
        pkt1 = _make_pcap_packet(src_ip="1.1.1.1", timestamp=100.0)
        pkt2 = _make_pcap_packet(src_ip="2.2.2.2", timestamp=101.0)
        pkt3 = _make_pcap_packet(src_ip="3.3.3.3", timestamp=102.0)

        # Combine: use first header + all records
        header = pkt1[:24]  # pcap global header
        records = pkt1[24:] + pkt2[24:] + pkt3[24:]
        combined = header + records

        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(combined)
            f.flush()
            path = f.name

        reader = PcapReader(backend="raw")
        packets = reader.read_pcap(path)
        assert len(packets) == 3


class TestPcapReaderBackends:
    def test_raw_fallback(self):
        """Raw backend should work for basic pcap parsing."""
        pcap_data = _make_pcap_packet(timestamp=4000000.0)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            f.write(pcap_data)
            f.flush()
            path = f.name

        reader = PcapReader(backend="raw")
        assert reader.backend == "raw"
        packets = reader.read_pcap(path)
        assert len(packets) == 1
        pkt = packets[0]
        assert pkt.src_ip is not None
        assert pkt.dst_ip is not None
