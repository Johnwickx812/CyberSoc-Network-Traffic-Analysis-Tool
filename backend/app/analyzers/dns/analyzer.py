"""DNS analysis module with multi-feature anomaly and tunneling detectors."""

from __future__ import annotations

import logging
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "work", "click", "link", "gq", "ml", "cf", "tk",
    "buzz", "rest", "monster", "sbs", "cfd",
}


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
    fast_flux_indicators: list[dict] = field(default_factory=list)
    potential_dns_tunneling: list[dict] = field(default_factory=list)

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
            "fast_flux_indicators": self.fast_flux_indicators,
            "potential_dns_tunneling": self.potential_dns_tunneling,
            "total_queries": len(self.queries),
            "total_responses": len(self.responses),
        }


def _domain_entropy(domain: str | None) -> float:
    if not domain or not isinstance(domain, str):
        return 0.0
    domain_str = domain or ""
    label = domain_str.split(".")[0] if "." in domain_str else domain_str
    if not label:
        return 0.0
    freq = Counter(label.lower())
    length = len(label)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_dga_candidate(domain: str | None) -> bool:
    if not domain or not isinstance(domain, str):
        return False
    domain_str = domain or ""
    label = domain_str.split(".")[0] if "." in domain_str else domain_str
    if len(label) < 8:
        return False
    alpha = [c for c in label.lower() if c.isalpha()]
    if len(alpha) < 6:
        return False
    consonant_ratio = sum(1 for c in alpha if c in "bcdfghjklmnpqrstvwxyz") / len(alpha)
    entropy = _domain_entropy(domain)
    return entropy > 3.0 and consonant_ratio > 0.6


def _get_parent_domain(domain: str | None) -> str:
    if not domain or not isinstance(domain, str):
        return ""
    domain_str = domain or ""
    parts = domain_str.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain_str


class DNSAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> DNSAnalysis:
        if packets is None:
            packets = list(PacketCaptureReader(file_path).iter_packets())

        result = DNSAnalysis()
        domain_counter: Counter = Counter()
        domain_ips: dict[str, set[str]] = defaultdict(set)

        # DNS Tunneling correlation counters
        parent_subdomains: dict[str, set[str]] = defaultdict(set)
        parent_query_count: Counter = Counter()
        parent_txt_count: Counter = Counter()
        parent_total_len: dict[str, int] = defaultdict(int)

        # Host-specific query patterns
        host_nxdomain_counts: Counter = Counter()
        host_total_queries: Counter = Counter()

        # Phase 1: Aggregate data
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
                if pkt.src_ip:
                    host_total_queries[pkt.src_ip] += 1

                # Track parent domains for tunneling
                parent = _get_parent_domain(domain)
                label = domain.split(".")[0] if "." in domain else domain
                parent_subdomains[parent].add(label)
                parent_query_count[parent] += 1
                parent_total_len[parent] += len(label)

                # Check query type for TXT record
                qtype = str(dns.get("qry_type") or dns.get("dns_qry_type") or "")
                if "16" in qtype or "txt" in qtype.lower():
                    parent_txt_count[parent] += 1

                if len(domain) > 50:
                    result.long_domains.append(domain)

                # TLD Check
                tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
                if tld in SUSPICIOUS_TLDS:
                    result.suspicious_tlds.append(domain)

            rcode = dns.get("flags_rcode") or dns.get("dns_flags_rcode")
            if rcode and "3" in str(rcode):
                if qname:
                    domain = str(qname).rstrip(".")
                    result.nxdomain_requests.append(domain)
                    result.failed_lookups.append(domain)
                    if pkt.src_ip:
                        host_nxdomain_counts[pkt.src_ip] += 1

            for key in dns:
                key_str = str(key) if key is not None else ""
                if "a" == (key_str.split(".")[-1] if key_str else "") or key_str.endswith("_addr"):
                    ip = dns[key]
                    if ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", str(ip)):
                        ip_str = str(ip)
                        result.resolved_ips.append(ip_str)
                        if qname:
                            domain_ips[str(qname).rstrip(".")].add(ip_str)
                        result.responses.append({
                            "timestamp": pkt.timestamp,
                            "domain": str(qname).rstrip(".") if qname else "",
                            "resolved_ip": str(ip),
                        })

        result.domain_frequency = dict(domain_counter.most_common(100))
        result.top_queried_domains = [
            {"domain": d, "count": c} for d, c in domain_counter.most_common(20)
        ]

        # Phase 2: Feature assessment & probabilistic anomaly modeling
        for domain, count in domain_counter.items():
            domain_str = domain or ""
            label = domain_str.split(".")[0] if "." in domain_str else domain_str
            if len(label) < 6:
                continue

            # Digits & consonant ratios
            digits = sum(1 for c in label if c.isdigit())
            alpha = [c for c in label.lower() if c.isalpha()]
            digit_ratio = digits / len(label) if len(label) > 0 else 0.0
            consonant_ratio = sum(1 for c in alpha if c in "bcdfghjklmnpqrstvwxyz") / len(alpha) if len(alpha) > 0 else 0.0
            entropy = _domain_entropy(domain_str)

            # Check encoded layout patterns
            is_hex = bool(re.match(r"^[0-9a-fA-F]+$", label)) and len(label) > 12
            is_b32 = bool(re.match(r"^[a-z2-7]+$", label)) and len(label) > 16
            is_b64 = bool(re.match(r"^[a-zA-Z0-9+/=]+$", label)) and len(label) > 20

            subdomain_depth = len(domain_str.split(".")) - 1

            # DGA score features
            dga_score = 0
            dga_reasons = []
            if entropy >= 3.85:
                dga_score += 35
                dga_reasons.append("Very high label entropy")
            elif entropy >= 3.2:
                dga_score += 15
                dga_reasons.append("Moderately high entropy")

            if len(label) >= 20:
                dga_score += 25
                dga_reasons.append("Long subdomain label length")
            elif len(label) >= 12:
                dga_score += 10
                dga_reasons.append("Slightly long subdomain label")

            if consonant_ratio > 0.75:
                dga_score += 20
                dga_reasons.append("High consonant ratio")
            if digit_ratio > 0.35:
                dga_score += 15
                dga_reasons.append("High digit ratio")

            if is_hex or is_b32 or is_b64:
                dga_score += 15
                dga_reasons.append("Encoded-looking label pattern")

            if dga_score >= 40:
                result.random_domains.append(domain_str)
                result.potential_dga_domains.append({
                    "domain": domain_str,
                    "entropy": round(entropy, 2),
                    "confidence_score": min(dga_score, 100),
                    "reasons": dga_reasons,
                    "assessment": f"Potential DGA Behavior ({min(dga_score, 100)}% Confidence)",
                })

            # Suspicious TLD check
            tld = domain_str.rsplit(".", 1)[-1].lower() if "." in domain_str else ""
            if tld in SUSPICIOUS_TLDS:
                result.potential_malware_domains.append({
                    "domain": domain,
                    "reason": f"Suspicious TLD: .{tld} (threat-intel reputation warning only — not confirmation of malicious intent)",
                })

        # Phase 3: Parent-level DNS Tunneling Analysis
        for parent, subdomains in parent_subdomains.items():
            query_count = parent_query_count[parent]
            txt_count = parent_txt_count[parent]
            unique_sub_count = len(subdomains)

            if unique_sub_count < 3 and query_count < 10:
                continue

            tunneling_score = 0
            tunnel_reasons = []

            # Unique subdomains metric
            if unique_sub_count >= 25:
                tunneling_score += 45
                tunnel_reasons.append(f"High count of unique subdomain labels ({unique_sub_count})")
            elif unique_sub_count >= 8:
                tunneling_score += 20
                tunnel_reasons.append(f"Moderate count of unique subdomain labels ({unique_sub_count})")

            # High query rate
            if query_count >= 100:
                tunneling_score += 25
                tunnel_reasons.append(f"High parent domain query velocity ({query_count})")
            elif query_count >= 30:
                tunneling_score += 10
                tunnel_reasons.append(f"Moderate query velocity ({query_count})")

            # Large average subdomain label length (payload size)
            avg_sub_len = parent_total_len[parent] / query_count if query_count > 0 else 0
            if avg_sub_len >= 25:
                tunneling_score += 20
                tunnel_reasons.append(f"High average label length ({avg_sub_len:.1f} chars)")

            # TXT Record density
            txt_ratio = txt_count / query_count if query_count > 0 else 0.0
            if txt_ratio > 0.4 and query_count >= 5:
                tunneling_score += 20
                tunnel_reasons.append(f"High TXT record query ratio ({txt_ratio:.1%})")

            if tunneling_score >= 40:
                result.potential_dns_tunneling.append({
                    "parent_domain": parent,
                    "unique_labels": unique_sub_count,
                    "query_count": query_count,
                    "txt_count": txt_count,
                    "average_label_length": round(avg_sub_len, 1),
                    "confidence_score": min(tunneling_score, 100),
                    "reasons": tunnel_reasons,
                    "assessment": f"Potential DNS Tunneling Anomaly ({min(tunneling_score, 100)}% Confidence)",
                })

        # Phase 4: Fast Flux checking
        for domain, ips in domain_ips.items():
            if len(ips) >= 5:
                result.fast_flux_indicators.append({
                    "domain": domain,
                    "unique_ips": len(ips),
                    "ips": sorted(ips)[:10],
                    "reason": (
                        f"Domain resolved to {len(ips)} unique IPs — "
                        "may indicate fast flux redirection (also common with highly-distributed CDNs)"
                    ),
                })

        return result
