"""DNS analysis module."""

from __future__ import annotations

import logging
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "work", "click", "link", "gq", "ml", "cf", "tk",
    "buzz", "rest", "monster", "sbs", "cfd",
}

DGA_ENTROPY_THRESHOLD = 3.5


@dataclass
class DNSAnalysis:
    queries: list[dict] = field(default_factory=list)
    responses: list[dict] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    nxdomain_requests: list[str] = field(default_factory=list)
    failed_lookups: list[str] = field(default_factory=list)
    long_domains: list[str] = field(default_factory=list)
    random_domains: list[str] = field(default_factory=list)
    suspicious_tlds: list[str] = field(default_factory=list)
    top_queried_domains: list[dict] = field(default_factory=list)
    domain_frequency: dict[str, int] = field(default_factory=dict)
    potential_dga_domains: list[dict] = field(default_factory=list)
    potential_malware_domains: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "queries": self.queries[:500],
            "responses": self.responses[:500],
            "resolved_ips": sorted(set(self.resolved_ips)),
            "nxdomain_requests": sorted(set(self.nxdomain_requests)),
            "failed_lookups": sorted(set(self.failed_lookups)),
            "long_domains": sorted(set(self.long_domains)),
            "random_domains": sorted(set(self.random_domains)),
            "suspicious_tlds": sorted(set(self.suspicious_tlds)),
            "top_queried_domains": self.top_queried_domains,
            "domain_frequency": self.domain_frequency,
            "potential_dga_domains": self.potential_dga_domains,
            "potential_malware_domains": self.potential_malware_domains,
            "total_queries": len(self.queries),
            "total_responses": len(self.responses),
        }


def _domain_entropy(domain: str) -> float:
    label = domain.split(".")[0] if "." in domain else domain
    if not label:
        return 0.0
    freq = Counter(label.lower())
    length = len(label)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_dga_candidate(domain: str) -> bool:
    label = domain.split(".")[0] if "." in domain else domain
    if len(label) < 8:
        return False
    consonant_ratio = sum(1 for c in label.lower() if c in "bcdfghjklmnpqrstvwxyz") / max(len(label), 1)
    entropy = _domain_entropy(domain)
    return entropy > DGA_ENTROPY_THRESHOLD and consonant_ratio > 0.6


class DNSAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> DNSAnalysis:
        if packets is None:
            packets = list(PacketCaptureReader(file_path).iter_packets())

        result = DNSAnalysis()
        domain_counter: Counter = Counter()

        for pkt in packets:
            dns = pkt.layers.get("dns")
            if not dns:
                continue

            qname = dns.get("qry_name") or dns.get("dns_qry_name")
            if qname:
                domain = str(qname).rstrip(".")
                result.queries.append({
                    "timestamp": pkt.timestamp,
                    "domain": domain,
                    "src": pkt.src_ip,
                    "dst": pkt.dst_ip,
                })
                domain_counter[domain] += 1

                if len(domain) > 50:
                    result.long_domains.append(domain)
                if _is_dga_candidate(domain):
                    result.random_domains.append(domain)
                    result.potential_dga_domains.append({
                        "domain": domain,
                        "entropy": round(_domain_entropy(domain), 2),
                        "reason": "High entropy and consonant ratio suggest DGA",
                    })

                tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
                if tld in SUSPICIOUS_TLDS:
                    result.suspicious_tlds.append(domain)
                    result.potential_malware_domains.append({
                        "domain": domain,
                        "reason": f"Suspicious TLD: .{tld}",
                    })

            rcode = dns.get("flags_rcode") or dns.get("dns_flags_rcode")
            if rcode and "3" in str(rcode):
                if qname:
                    result.nxdomain_requests.append(str(qname).rstrip("."))
                    result.failed_lookups.append(str(qname).rstrip("."))

            for key in dns:
                if "a" == key.split(".")[-1] or key.endswith("_addr"):
                    ip = dns[key]
                    if ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", str(ip)):
                        result.resolved_ips.append(str(ip))
                        result.responses.append({
                            "timestamp": pkt.timestamp,
                            "domain": str(qname).rstrip(".") if qname else "",
                            "resolved_ip": str(ip),
                        })

        result.domain_frequency = dict(domain_counter.most_common(100))
        result.top_queried_domains = [
            {"domain": d, "count": c} for d, c in domain_counter.most_common(20)
        ]
        return result
