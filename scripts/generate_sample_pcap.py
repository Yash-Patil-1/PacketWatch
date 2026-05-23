#!/usr/bin/env python3
"""
PacketWatch - Sample PCAP Generator

Generates a PCAP file with simulated network attack traffic for testing:
  - SYN port scan (10+ ports from internal host)
  - DNS tunneling (high-entropy subdomains + high query volume)
  - C2 beaconing (regular connection intervals)
  - SSH brute force (many SYN to port 22)
  - Data exfiltration (large outbound transfer)

Usage:
    python scripts/generate_sample_pcap.py [output_path]

Default output: sample_traffic.pcap in the project root.
"""

import os
import struct
import sys
import math
import random

random.seed(42)  # Deterministic output


def _ip_to_bytes(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def _build_packet_record(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,  # 6=TCP, 17=UDP
    timestamp: float,
    payload_size: int = 64,
    tcp_flags: int = 0x02,  # SYN
    extra_payload: bytes = b"",
) -> bytes:
    """Build a PCAP packet record (Ethernet + IP + TCP/UDP + payload)."""

    total_inner = 20 + (20 if protocol == 6 else 8) + payload_size + len(extra_payload)

    # Ethernet header (14 bytes) + IP (20) + TCP/UDP
    eth = b"\x00" * 6 + b"\x00" * 6 + struct.pack("!H", 0x0800)

    # IP header
    ip_ver_ihl = 0x45
    ip_total_length = 20 + (20 if protocol == 6 else 8) + payload_size + len(extra_payload)
    ip_id = random.randint(0, 65535)
    ip_flags_frag = 0
    ip_ttl = 64

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        ip_ver_ihl, 0, ip_total_length,
        ip_id, ip_flags_frag, ip_ttl, protocol,
        0,
        _ip_to_bytes(src_ip), _ip_to_bytes(dst_ip),
    )

    if protocol == 6:
        # TCP header (20 bytes)
        tcp_seq = random.randint(1000, 999999)
        tcp_ack = 0
        tcp_offset_res = 0x50
        tcp_window = 65535
        tcp_urgent = 0
        tcp_header = struct.pack(
            "!HHIIBBHHH",
            src_port, dst_port, tcp_seq, tcp_ack,
            tcp_offset_res, tcp_flags,
            tcp_window, 0, tcp_urgent,
        )
    else:
        # UDP header (8 bytes)
        udp_len = 8 + payload_size + len(extra_payload)
        udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)

    payload = b"A" * payload_size + extra_payload

    if protocol == 6:
        packet_data = eth + ip_header + tcp_header + payload
    else:
        packet_data = eth + ip_header + udp_header + payload

    # PCAP record header (16 bytes)
    ts_sec = int(timestamp)
    ts_usec = int((timestamp - ts_sec) * 1_000_000)
    incl_len = len(packet_data)
    orig_len = len(packet_data)

    return struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len) + packet_data


def _build_dns_payload(domain: str) -> bytes:
    """Build a minimal DNS query payload for the given domain."""
    labels = domain.rstrip(".").split(".")
    payload = b"\x00\x01"  # id
    payload += struct.pack("!H", 0x0100)  # flags: standard query
    payload += struct.pack("!H", 1)  # qdcount
    payload += struct.pack("!H", 0)  # ancount
    payload += struct.pack("!H", 0)  # nscount
    payload += struct.pack("!H", 0)  # arcount
    for label in labels:
        payload += bytes([len(label)])
        payload += label.encode()
    payload += b"\x00"  # terminator
    payload += struct.pack("!HH", 1, 1)  # qtype=A, qclass=IN
    return payload


def generate_pcap(output_path: str) -> None:
    """Generate a PCAP file with simulated attack traffic."""
    records: list[bytes] = []

    # Timestamps start at 1000.0
    ts = 1000.0

    # Normal traffic baseline
    for i in range(20):
        records.append(_build_packet_record(
            f"192.168.1.{random.randint(2, 50)}",
            "8.8.8.8",
            random.randint(40000, 60000),
            443, 6, ts + i * 2,
            payload_size=random.randint(40, 200),
            tcp_flags=0x10 | 0x02,  # SYN-ACK
        ))
    ts += 40

    # ===================================================================
    # 1. SYN PORT SCAN (10.0.0.5 scans 192.168.1.1 on many ports)
    # ===================================================================
    scan_src = "10.0.0.5"
    scan_dst = "192.168.1.1"
    for port in [22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 3306, 3389, 8080, 8443]:
        records.append(_build_packet_record(
            scan_src, scan_dst,
            40000 + port, port, 6, ts + port * 0.05,
            payload_size=0, tcp_flags=0x02,  # SYN
        ))
    ts += 2

    # ===================================================================
    # 2. FIN SCAN (another source)
    # ===================================================================
    fin_src = "10.0.0.99"
    for port in [21, 22, 23, 25, 80, 443, 8080]:
        records.append(_build_packet_record(
            fin_src, scan_dst,
            50000 + port, port, 6, ts + port * 0.03,
            payload_size=0, tcp_flags=0x01,  # FIN
        ))
    ts += 2

    # ===================================================================
    # 3. DNS TUNNELING — high-entropy domains
    # ===================================================================
    dns_src = "192.168.1.100"
    tunnel_domains = [
        "x7Gk9mQ2pR5vBn4w.evil-tunnel.xyz",
        "aB3xY8zP0qL2mN5v.evil-tunnel.xyz",
        "R9tK1wF6cH4nM2jP.evil-tunnel.xyz",
        "D5vL8sX2gH7qW3nR.evil-tunnel.xyz",
        "mN4jP6tK9wF2cH1.evil-tunnel.xyz",
        "Z8pQ3rT6yU1iO4wL.evil-tunnel.xyz",
        "C7hN2mB5vX9kL1jP.evil-tunnel.xyz",
        "F4dG8sA2qW6eR5tY.evil-tunnel.xyz",
    ]
    for i, domain in enumerate(tunnel_domains):
        dns_payload = _build_dns_payload(domain)
        records.append(_build_packet_record(
            dns_src, "8.8.8.8",
            40000 + i, 53, 17, ts + i * 0.3,
            payload_size=len(dns_payload),
            extra_payload=dns_payload,
        ))
    ts += 3

    # High volume DNS queries
    for i in range(35):
        domain_name = f"sub{i}.legit-domain.com"
        dns_payload = _build_dns_payload(domain_name)
        records.append(_build_packet_record(
            dns_src, "8.8.8.8",
            50000 + i, 53, 17, ts + i * 0.5,
            payload_size=len(dns_payload),
            extra_payload=dns_payload,
        ))
    ts += 5

    # ===================================================================
    # 4. C2 BEACONING — regular connections to external C2 server
    # ===================================================================
    beacon_src = "10.0.0.50"
    c2_server = "203.0.113.5"
    for i in range(8):
        records.append(_build_packet_record(
            beacon_src, c2_server,
            40000 + i, 443, 6, ts + i * 60.0,
            payload_size=random.randint(1000, 2000),
            tcp_flags=0x10 | 0x02,  # SYN-ACK
        ))
    ts += 8 * 60 + 5

    # ===================================================================
    # 5. SSH BRUTE FORCE — many SYNs to port 22
    # ===================================================================
    brute_src = "192.168.1.200"
    brute_dst = "10.0.0.1"
    for i in range(20):
        records.append(_build_packet_record(
            brute_src, brute_dst,
            50000 + i, 22, 6, ts + i * 0.5,
            payload_size=0, tcp_flags=0x02,  # SYN
        ))
    ts += 12

    # ===================================================================
    # 6. DATA EXFILTRATION — large outbound transfer
    # ===================================================================
    exfil_src = "10.0.0.10"
    exfil_dst = "203.0.113.200"
    # Multiple large packets to simulate exfil
    for i in range(50):
        records.append(_build_packet_record(
            exfil_src, exfil_dst,
            40000, 443, 6, ts + i * 0.1,
            payload_size=40000,  # ~40KB per packet
            tcp_flags=0x10 | 0x02,  # SYN-ACK (established)
        ))
    ts += 6

    # ===================================================================
    # 7. Balanced traffic (should NOT trigger exfil)
    # ===================================================================
    for i in range(10):
        records.append(_build_packet_record(
            "10.0.0.10", exfil_dst,
            40001, 443, 6, ts + i * 1.0,
            payload_size=500,
            tcp_flags=0x10 | 0x02,
        ))
    ts += 5

    # ===================================================================
    # 8. Normal traffic after attacks
    # ===================================================================
    for i in range(10):
        records.append(_build_packet_record(
            f"192.168.1.{random.randint(2, 50)}",
            "8.8.8.8",
            random.randint(40000, 60000),
            443, 6, ts + i * 3,
            payload_size=random.randint(100, 500),
            tcp_flags=0x10 | 0x02,
        ))

    # Build PCAP file
    # Global header (24 bytes)
    pcap_header = struct.pack(
        "<IHHIIII",
        0xa1b2c3d4,  # magic
        2, 4,        # version
        0,           # thiszone
        0,           # sigfigs
        65535,       # snaplen
        1,           # link type: Ethernet
    )

    with open(output_path, "wb") as f:
        f.write(pcap_header)
        for record in records:
            f.write(record)

    print(f"[+] Generated sample PCAP: {output_path}")
    print(f"    Records: {len(records)}")
    print(f"    Size:    {os.path.getsize(output_path) / 1024:.1f} KB")
    print()
    print("    Traffic includes:")
    print("      - SYN port scan (10.0.0.5 → 192.168.1.1, 16 ports)")
    print("      - FIN scan (10.0.0.99 → 192.168.1.1, 7 ports)")
    print("      - DNS tunneling (192.168.1.100 → 8.8.8.8, high-entropy domains + volume)")
    print("      - C2 beaconing (10.0.0.50 → 203.0.113.5, every 60s)")
    print("      - SSH brute force (192.168.1.200 → 10.0.0.1, 20 attempts)")
    print("      - Data exfiltration (10.0.0.10 → 203.0.113.200, ~2MB outbound)")


if __name__ == "__main__":
    output = sys.argv[1] if len(sys.argv) > 1 else "sample_traffic.pcap"
    generate_pcap(output)
