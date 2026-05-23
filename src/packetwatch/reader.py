"""
PacketWatch - PCAP Reader

Reads PCAP and PCAPNG files using Scapy (primary) with pyshark (optional fallback).
Falls back to a built-in raw binary parser when no external libraries are available.
Returns parsed Packet objects for downstream analysis.
"""

import os
import struct
import socket
from pathlib import Path
from typing import Optional

from .models import Packet


# ---------------------------------------------------------------------------
# Raw binary PCAP parser (zero external dependencies)
# ---------------------------------------------------------------------------

def _parse_raw_pcap(filepath: str) -> list[Packet]:
    """Parse a PCAP file using only the standard library (struct-based).

    Handles Ethernet, IPv4 (with variable IHL), TCP, UDP.
    Does NOT handle: IPv6, 802.1Q VLAN tags, PCAPNG format, IP options in complex cases.
    """
    packets: list[Packet] = []

    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except (OSError, IOError):
        return []

    if len(data) < 24:
        return []

    # PCAP global header (24 bytes)
    magic = struct.unpack("<I", data[0:4])[0]

    # Support both magic numbers (big-endian and little-endian)
    if magic == 0xa1b2c3d4:
        endian = "<"
    elif magic == 0xd4c3b2a1:
        endian = ">"
    else:
        return []  # Not a PCAP file

    # version_major, version_minor, thiszone, sigfigs, snaplen, link_type
    link_type = struct.unpack(f"{endian}I", data[20:24])[0]

    # Only Ethernet (link_type == 1) supported for raw parsing
    if link_type != 1:
        return []

    offset = 24
    while offset + 16 <= len(data):
        # Packet record header (16 bytes)
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[offset:offset + 16])
        offset += 16

        if incl_len == 0 or offset + incl_len > len(data):
            break

        pkt_data = data[offset:offset + incl_len]
        offset += incl_len

        packet = _parse_raw_ethernet_frame(pkt_data, ts_sec + ts_usec / 1_000_000)
        if packet is not None:
            packets.append(packet)

    return packets


def _parse_raw_ethernet_frame(frame: bytes, timestamp: float) -> Optional[Packet]:
    """Parse a single Ethernet frame from raw bytes."""
    if len(frame) < 14:
        return None

    # Ethernet header: dst(6) + src(6) + ethertype(2)
    ethertype = struct.unpack("!H", frame[12:14])[0]

    ip_offset = 14
    # Skip 802.1Q VLAN tag if present (ethertype 0x8100)
    if ethertype == 0x8100 and len(frame) >= 18:
        ethertype = struct.unpack("!H", frame[16:18])[0]
        ip_offset = 18

    if ethertype != 0x0800:  # Not IPv4
        return None

    return _parse_raw_ipv4(frame, ip_offset, timestamp)


def _parse_raw_ipv4(frame: bytes, offset: int, timestamp: float) -> Optional[Packet]:
    """Parse IPv4 header from raw bytes."""
    if offset + 20 > len(frame):
        return None

    ip_header = frame[offset:]

    # Version (4) + IHL (4 bits)
    ver_ihl = ip_header[0]
    # ihl = ver_ihl & 0x0F
    ip_header_len = (ver_ihl & 0x0F) * 4  # IHL * 4 = bytes

    if ip_header_len < 20 or offset + ip_header_len > len(frame):
        return None

    # total_length, id, flags_fragment, ttl, protocol, checksum
    total_length = struct.unpack("!H", ip_header[2:4])[0]
    protocol = ip_header[9]
    src_ip = socket.inet_ntoa(ip_header[12:16])
    dst_ip = socket.inet_ntoa(ip_header[16:20])

    payload_offset = offset + ip_header_len
    payload_length = total_length - ip_header_len

    packet = Packet(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        length=total_length,
        info=f"{src_ip} -> {dst_ip}",
    )

    if protocol == 6:  # TCP
        packet.protocol = "TCP"
        _parse_raw_tcp(packet, frame, payload_offset, payload_length)
    elif protocol == 17:  # UDP
        packet.protocol = "UDP"
        _parse_raw_udp(packet, frame, payload_offset)
    elif protocol == 1:  # ICMP
        packet.protocol = "ICMP"
    else:
        packet.protocol = "OTHER"

    return packet


def _parse_raw_tcp(packet: Packet, frame: bytes, offset: int, payload_length: int) -> None:
    """Parse TCP header from raw bytes and populate the packet."""
    if offset + 20 > len(frame):
        return

    tcp_header = frame[offset:]
    packet.src_port = struct.unpack("!H", tcp_header[0:2])[0]
    packet.dst_port = struct.unpack("!H", tcp_header[2:4])[0]

    # Data offset (upper 4 bits of byte 12)
    data_offset = (tcp_header[12] >> 4) * 4
    if data_offset < 20:
        data_offset = 20

    # TCP Flags (byte 13)
    flags_byte = tcp_header[13]
    flags = []
    if flags_byte & 0x02:
        flags.append("SYN")
    if flags_byte & 0x10:
        flags.append("ACK")
    if flags_byte & 0x01:
        flags.append("FIN")
    if flags_byte & 0x04:
        flags.append("RST")
    if flags_byte & 0x08:
        flags.append("PSH")
    if flags_byte & 0x20:
        flags.append("URG")
    packet.tcp_flags = ",".join(flags)

    # Extract HTTP from payload
    http_offset = offset + data_offset
    if http_offset < len(frame):
        raw_data = frame[http_offset:]
        _try_parse_http(packet, raw_data)


def _parse_raw_udp(packet: Packet, frame: bytes, offset: int) -> None:
    """Parse UDP header from raw bytes and populate the packet."""
    if offset + 8 > len(frame):
        return

    udp_header = frame[offset:]
    packet.src_port = struct.unpack("!H", udp_header[0:2])[0]
    packet.dst_port = struct.unpack("!H", udp_header[2:4])[0]

    # DNS on port 53
    if packet.src_port == 53 or packet.dst_port == 53:
        dns_offset = offset + 8
        if dns_offset < len(frame):
            _try_parse_dns(packet, frame[dns_offset:])


def _try_parse_http(packet: Packet, data: bytes) -> None:
    """Attempt to extract HTTP method/URI/host from raw TCP payload."""
    try:
        text = data.decode("utf-8", errors="replace")
        if text.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ")):
            parts = text.split("\r\n")
            if parts:
                method_parts = parts[0].split(" ")
                if len(method_parts) >= 2:
                    packet.http_method = method_parts[0]
                    packet.http_uri = method_parts[1]
            for line in parts:
                if line.lower().startswith("host:"):
                    packet.http_host = line.split(":", 1)[1].strip()
                elif line.lower().startswith("user-agent:"):
                    packet.http_user_agent = line.split(":", 1)[1].strip()
    except Exception:
        pass


def _try_parse_dns(packet: Packet, data: bytes) -> None:
    """Attempt basic DNS query extraction from raw UDP payload."""
    try:
        if len(data) < 12:
            return
        # DNS header: id(2), flags(2), qdcount(2), ancount(2), nscount(2), arcount(2)
        qdcount = struct.unpack("!H", data[4:6])[0]
        if qdcount == 0:
            return

        # Parse query name (labels)
        offset = 12
        labels = []
        while offset < len(data):
            label_len = data[offset]
            if label_len == 0:
                offset += 1
                break
            if label_len & 0xC0:  # Compressed label (pointer)
                offset += 2
                break
            offset += 1
            if offset + label_len > len(data):
                break
            labels.append(data[offset:offset + label_len].decode("utf-8", errors="replace"))
            offset += label_len

        if labels:
            packet.dns_query = ".".join(labels)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# PcapReader class
# ---------------------------------------------------------------------------

class PcapReader:
    """Reads PCAP files using Scapy with optional pyshark fallback.

    Scapy is the primary engine. Falls back through:
      1. Scapy (best protocol dissection)
      2. pyshark/TShark (Wireshark's dissection engine)
      3. Raw binary parser (stdlib only, no external deps)

    The reader auto-detects which backends are available at init time.
    """

    def __init__(self, prefer_tshark: bool = False, backend: Optional[str] = None):
        self.prefer_tshark = prefer_tshark
        self._scapy_available = self._check_scapy()
        self._tshark_available = self._check_tshark()
        self._parsed_count = 0
        self._error_count = 0

        # Allow forcing a specific backend
        if backend == "raw":
            self._scapy_available = False
            self._tshark_available = False
        elif backend == "scapy":
            self._tshark_available = False
        elif backend == "tshark":
            self._scapy_available = False

    @property
    def backend(self) -> str:
        """Return the active parsing backend."""
        if self.prefer_tshark and self._tshark_available:
            return "pyshark"
        if self._scapy_available:
            return "scapy"
        if self._tshark_available:
            return "pyshark"
        return "raw"

    @staticmethod
    def _check_scapy() -> bool:
        try:
            import scapy  # noqa: F401
            return True
        except ImportError:
            return False

    @staticmethod
    def _check_tshark() -> bool:
        """Check if TShark (pyshark backend) is available."""
        try:
            import pyshark  # noqa: F401
            import shutil
            return shutil.which("tshark") is not None
        except ImportError:
            return False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def read(self, filepath: str) -> list[Packet]:
        """Read a PCAP file and return parsed packets.

        Tries each available backend in order, falling through to the next
        on failure. Returns empty list if no backend succeeds.

        Args:
            filepath: Path to the PCAP file.

        Returns:
            List of Packet objects. Empty list if file not found or unparseable.
        """
        path = Path(filepath)
        if not path.exists():
            return []

        self._parsed_count = 0
        self._error_count = 0

        backends = []
        if self.prefer_tshark and self._tshark_available:
            backends.append("tshark")
        if self._scapy_available:
            backends.append("scapy")
        if self._tshark_available and "tshark" not in backends:
            backends.append("tshark")
        backends.append("raw")  # Always available

        for backend in backends:
            try:
                if backend == "tshark":
                    pkts = self._parse_with_tshark(filepath)
                elif backend == "scapy":
                    pkts = self._parse_with_scapy(filepath)
                else:
                    pkts = self._parse_raw(filepath)
                if pkts:
                    return pkts
                # Backend returned 0 packets — fall through to next backend
            except Exception:
                continue

        return []

    def read_pcap(self, filepath: str) -> list[Packet]:
        """Alias for read()."""
        return self.read(filepath)

    def get_pcap_info(self, filepath: str) -> dict:
        """Get summary info about a PCAP file without full parsing."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"PCAP file not found: {filepath}")

        size_mb = os.path.getsize(filepath) / (1024 * 1024)

        info = {
            "filename": path.name,
            "filepath": str(path.resolve()),
            "size_mb": round(size_mb, 2),
        }

        if self._scapy_available:
            try:
                from scapy.utils import rdpcap
                from scapy.layers.inet import IP, TCP, UDP, ICMP

                pkts = rdpcap(filepath, count=0)
                info["total_packets"] = len(pkts)

                proto_count = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
                ip_count = 0
                for p in pkts:
                    if p.haslayer(IP):
                        ip_count += 1
                    if p.haslayer(TCP):
                        proto_count["TCP"] += 1
                    elif p.haslayer(UDP):
                        proto_count["UDP"] += 1
                    elif p.haslayer(ICMP):
                        proto_count["ICMP"] += 1
                    else:
                        proto_count["OTHER"] += 1

                info["ip_packets"] = ip_count
                info["protocols"] = {k: v for k, v in proto_count.items() if v > 0}

                if len(pkts) > 0:
                    info["start_time"] = float(pkts[0].time)
                    info["end_time"] = float(pkts[-1].time)
                    info["duration_seconds"] = round(info["end_time"] - info["start_time"], 2)

            except Exception:
                info["parse_error"] = "Could not parse PCAP metadata"

        return info

    @property
    def stats(self) -> dict:
        """Get reader statistics."""
        return {
            "parsed": self._parsed_count,
            "errors": self._error_count,
            "engine": self.backend,
        }

    # ------------------------------------------------------------------
    # Scapy backend
    # ------------------------------------------------------------------

    def _parse_with_scapy(self, filepath: str) -> list[Packet]:
        from scapy.utils import rdpcap
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.dns import DNS, DNSQR
        from scapy.packet import Raw

        packets: list[Packet] = []
        try:
            scapy_packets = rdpcap(filepath)
        except Exception as e:
            raise RuntimeError(f"Scapy failed to read {filepath}: {e}") from e

        for pkt in scapy_packets:
            try:
                parsed = self._parse_scapy_packet(pkt)
                if parsed:
                    packets.append(parsed)
                    self._parsed_count += 1
            except Exception:
                self._error_count += 1

        return packets

    def _parse_scapy_packet(self, pkt) -> Optional[Packet]:
        if not pkt.haslayer(IP):
            return None

        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.dns import DNS, DNSQR
        from scapy.packet import Raw

        ip = pkt[IP]
        packet = Packet(
            timestamp=float(pkt.time),
            src_ip=ip.src,
            dst_ip=ip.dst,
            protocol="TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else "ICMP" if pkt.haslayer(ICMP) else "OTHER",
            length=len(pkt),
            info=str(pkt.summary())[:200],
        )

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            packet.src_port = tcp.sport
            packet.dst_port = tcp.dport
            flags = []
            if tcp.flags & 0x02:
                flags.append("SYN")
            if tcp.flags & 0x10:
                flags.append("ACK")
            if tcp.flags & 0x01:
                flags.append("FIN")
            if tcp.flags & 0x04:
                flags.append("RST")
            if tcp.flags & 0x08:
                flags.append("PSH")
            if tcp.flags & 0x20:
                flags.append("URG")
            packet.tcp_flags = ",".join(flags)

        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            packet.src_port = udp.sport
            packet.dst_port = udp.dport

        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 0:
                if dns.haslayer(DNSQR):
                    qname = dns[DNSQR].qname
                    packet.dns_query = qname.decode("utf-8", errors="replace") if isinstance(qname, bytes) else str(qname)
                    packet.dns_query_type = str(dns[DNSQR].qtype)
            else:
                packet.dns_response = str(dns.ancount) + " answers"

        if pkt.haslayer(Raw):
            raw_data = bytes(pkt[Raw]).decode("utf-8", errors="replace")
            if raw_data.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
                parts = raw_data.split("\r\n")
                if parts:
                    method_parts = parts[0].split(" ")
                    if len(method_parts) >= 2:
                        packet.http_method = method_parts[0]
                        packet.http_uri = method_parts[1]
                for line in parts:
                    if line.lower().startswith("host:"):
                        packet.http_host = line.split(":", 1)[1].strip()
                    elif line.lower().startswith("user-agent:"):
                        packet.http_user_agent = line.split(":", 1)[1].strip()

        return packet

    # ------------------------------------------------------------------
    # pyshark (TShark) backend
    # ------------------------------------------------------------------

    def _parse_with_tshark(self, filepath: str) -> list[Packet]:
        import pyshark

        packets: list[Packet] = []
        try:
            cap = pyshark.FileCapture(
                filepath,
                keep_packets=False,
                use_json=True,
                include_raw=False,
            )
            for pkt in cap:
                try:
                    parsed = self._parse_tshark_packet(pkt)
                    if parsed:
                        packets.append(parsed)
                        self._parsed_count += 1
                except Exception:
                    self._error_count += 1
            cap.close()
        except Exception as e:
            raise RuntimeError(f"TShark failed to read {filepath}: {e}") from e

        return packets

    def _parse_tshark_packet(self, pkt) -> Optional[Packet]:
        try:
            ip_layer = getattr(pkt, "ip", None)
            if ip_layer is None:
                return None

            packet = Packet(
                timestamp=float(pkt.sniff_timestamp),
                src_ip=ip_layer.src,
                dst_ip=ip_layer.dst,
                length=int(getattr(pkt, "length", 0)),
                info=str(getattr(pkt, "info", ""))[:200],
            )

            if hasattr(pkt, "tcp"):
                packet.protocol = "TCP"
                packet.src_port = int(pkt.tcp.srcport)
                packet.dst_port = int(pkt.tcp.dstport)
                flags = []
                tcp_flags = int(getattr(pkt.tcp, "flags", "0"), 16) if hasattr(pkt.tcp, "flags") else 0
                if tcp_flags & 0x02:
                    flags.append("SYN")
                if tcp_flags & 0x10:
                    flags.append("ACK")
                if tcp_flags & 0x01:
                    flags.append("FIN")
                if tcp_flags & 0x04:
                    flags.append("RST")
                packet.tcp_flags = ",".join(flags)
            elif hasattr(pkt, "udp"):
                packet.protocol = "UDP"
                packet.src_port = int(pkt.udp.srcport)
                packet.dst_port = int(pkt.udp.dstport)
            elif hasattr(pkt, "icmp"):
                packet.protocol = "ICMP"
            else:
                packet.protocol = "OTHER"

            if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name"):
                packet.dns_query = pkt.dns.qry_name

            if hasattr(pkt, "http"):
                if hasattr(pkt.http, "request_method"):
                    packet.http_method = pkt.http.request_method
                if hasattr(pkt.http, "host"):
                    packet.http_host = pkt.http.host
                if hasattr(pkt.http, "request_uri"):
                    packet.http_uri = pkt.http.request_uri

            return packet

        except (AttributeError, ValueError, TypeError):
            return None

    # ------------------------------------------------------------------
    # Raw binary backend
    # ------------------------------------------------------------------

    def _parse_raw(self, filepath: str) -> list[Packet]:
        """Parse a PCAP file using the built-in raw binary parser."""
        packets = _parse_raw_pcap(filepath)
        self._parsed_count = len(packets)
        return packets
