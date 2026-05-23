"""
DNS Tunnel Detector

Detects DNS tunneling activity including:
- High-entropy domain names (Shannon entropy)
- Oversized TXT records
- Excessive DNS query volume from single source

MITRE ATT&CK: T1572 - Protocol Tunneling
"""

import math
from collections import defaultdict

from ..models import Packet, Flow, Anomaly, AnomalySeverity
from . import BaseDetector, register


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        probability = data.count(char) / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    return entropy


@register
class DnsTunnelDetector(BaseDetector):
    """Detects DNS tunneling via entropy, TXT records, and query volume."""

    name = "dns_tunnel"
    description = "Detects DNS tunneling via high-entropy domains, oversized TXT records, and query volume anomalies"
    mitre_technique = "T1572 - Protocol Tunneling"
    severity = "MEDIUM"

    # Thresholds
    ENTROPY_THRESHOLD = 4.0        # Shannon entropy for suspicious domains
    HIGH_ENTROPY_THRESHOLD = 4.5   # Very likely tunneling
    TXT_SIZE_THRESHOLD = 512       # Bytes - oversized TXT record
    QUERY_RATE_THRESHOLD = 30      # Queries per minute for suspicious volume
    HIGH_QUERY_RATE = 60           # Queries per minute for high confidence

    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        anomalies: list[Anomaly] = []

        dns_packets = [p for p in packets if p.protocol == "UDP" and (p.src_port == 53 or p.dst_port == 53)]

        if not dns_packets:
            return anomalies

        # Analyze domain entropy
        entropy_results = self._analyze_domain_entropy(packets, dns_packets)
        anomalies.extend(entropy_results)

        # Analyze TXT record sizes
        txt_results = self._analyze_txt_records(packets, dns_packets)
        anomalies.extend(txt_results)

        # Analyze query volume
        volume_results = self._analyze_query_volume(dns_packets)
        anomalies.extend(volume_results)
        return anomalies

    def _analyze_domain_entropy(self, packets: list[Packet], dns_packets: list[Packet]) -> list[Anomaly]:
        """Detect high-entropy domain names indicative of DNS tunneling."""
        anomalies: list[Anomaly] = []

        # Collect DNS queries per source
        source_queries: dict[str, list[dict]] = defaultdict(list)

        for pkt in dns_packets:
            query = pkt.dns_query
            if not query or query.endswith(("arpa", "local", "home")):
                continue

            # Only analyze the subdomain part (before the registered domain)
            src_ip = pkt.src_ip if pkt.dst_port == 53 else pkt.dst_ip
            source_queries[src_ip].append({
                "query": query,
                "timestamp": pkt.timestamp,
                "subdomain": query.split(".")[0] if "." in query else query,
                "full_domain": query,
            })

        for src_ip, queries in source_queries.items():
            if not queries:
                continue

            # Check entropy of each query's subdomain
            high_entropy_queries = []
            max_entropy = 0.0
            worst_query = ""

            for q in queries:
                subdomain = q["subdomain"]
                ent = shannon_entropy(subdomain)
                if ent > max_entropy:
                    max_entropy = ent
                    worst_query = q["full_domain"]
                if ent >= self.ENTROPY_THRESHOLD:
                    high_entropy_queries.append(q["full_domain"])

            if not high_entropy_queries:
                continue

            severity = AnomalySeverity.HIGH if max_entropy >= self.HIGH_ENTROPY_THRESHOLD else AnomalySeverity.MEDIUM

            anomalies.append(Anomaly(
                detector=self.name,
                severity=severity,
                title="High-Entropy DNS Query Detected",
                description=f"{src_ip} queried high-entropy domain '{worst_query}' (entropy: {max_entropy:.2f})",
                source_ip=src_ip,
                score=min(100, int(max_entropy * 20)),
                details={
                    "max_entropy": round(max_entropy, 2),
                    "high_entropy_count": len(high_entropy_queries),
                    "sample_domains": high_entropy_queries[:10],
                    "total_queries": len(queries),
                },
                mitre_technique=self.mitre_technique,
                timestamp=queries[0]["timestamp"],
            ))

        return anomalies

    def _analyze_txt_records(self, packets: list[Packet], dns_packets: list[Packet]) -> list[Anomaly]:
        """Detect oversized TXT records used for DNS tunneling."""
        anomalies: list[Anomaly] = []

        # DNS responses with large payloads
        response_sizes: dict[str, list[float]] = defaultdict(list)

        for pkt in packets:
            # Check for DNS responses with data
            if pkt.protocol != "UDP":
                continue
            if pkt.src_port != 53:  # Response comes from port 53
                continue
            if pkt.length < 100:  # Skip small responses
                continue

            src_ip = pkt.dst_ip  # The client that received the response
            response_sizes[src_ip].append(pkt.length)

        for src_ip, sizes in response_sizes.items():
            large_records = [s for s in sizes if s >= self.TXT_SIZE_THRESHOLD]
            if not large_records:
                continue

            max_size = max(large_records)

            anomalies.append(Anomaly(
                detector=self.name,
                severity=AnomalySeverity.HIGH,
                title="Oversized DNS Response Detected",
                description=f"{src_ip} received {len(large_records)} oversized DNS responses (max: {max_size} bytes)",
                source_ip=src_ip,
                score=min(100, int(max_size / 10)),
                details={
                    "oversized_count": len(large_records),
                    "max_size_bytes": max_size,
                    "total_responses": len(sizes),
                },
                mitre_technique=self.mitre_technique,
            ))

        return anomalies

    def _analyze_query_volume(self, dns_packets: list[Packet]) -> list[Anomaly]:
        """Detect excessive DNS query volume from a single source."""
        anomalies: list[Anomaly] = []

        # Count queries per source
        source_query_count: dict[str, int] = defaultdict(int)
        source_times: dict[str, list[float]] = defaultdict(list)

        for pkt in dns_packets:
            src_ip = pkt.src_ip if pkt.dst_port == 53 else pkt.dst_ip
            source_query_count[src_ip] += 1
            source_times[src_ip].append(pkt.timestamp)

        for src_ip, count in source_query_count.items():
            if count < self.QUERY_RATE_THRESHOLD:
                continue

            # Calculate query rate
            times = sorted(source_times[src_ip])
            if len(times) < 2:
                continue

            duration = times[-1] - times[0]
            if duration <= 0:
                continue

            rate_per_minute = (count / duration) * 60

            if rate_per_minute >= self.QUERY_RATE_THRESHOLD:
                severity = AnomalySeverity.HIGH if rate_per_minute >= self.HIGH_QUERY_RATE else AnomalySeverity.MEDIUM

                anomalies.append(Anomaly(
                    detector=self.name,
                    severity=severity,
                    title="Excessive DNS Query Volume Detected",
                    description=f"{src_ip} made {count} DNS queries ({rate_per_minute:.0f}/min) — possible tunneling",
                    source_ip=src_ip,
                    score=min(100, int(rate_per_minute)),
                    details={
                        "total_queries": count,
                        "rate_per_minute": round(rate_per_minute, 1),
                        "duration_seconds": round(duration, 1),
                    },
                    mitre_technique=self.mitre_technique,
                    timestamp=times[0],
                ))

        return anomalies
