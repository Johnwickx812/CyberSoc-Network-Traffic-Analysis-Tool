"""IOC extraction module."""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import ParsedPacket
from app.analyzers.dns import DNSAnalysis
from app.analyzers.http import HTTPAnalysis
from app.analyzers.tls import TLSAnalysis

logger = logging.getLogger(__name__)

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+")
DOMAIN_PATTERN = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}")
HASH_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
HASH_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
HASH_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
REGISTRY_PATTERN = re.compile(r"(?i)\b(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[a-zA-Z0-9_\\-]+\b")
CVE_PATTERN = re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b")


@dataclass
class IOCData:
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    hashes: dict[str, list[str]] = field(default_factory=lambda: {"md5": [], "sha1": [], "sha256": []})
    file_names: list[str] = field(default_factory=list)
    certificates: list[dict] = field(default_factory=list)
    user_agents: list[str] = field(default_factory=list)
    ja3_fingerprints: list[str] = field(default_factory=list)
    registry_references: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        items = []
        for ip in sorted(set(self.ips)):
            items.append({"type": "ipv4" if ":" not in ip else "ipv6", "value": ip, "occurrences": self.ips.count(ip), "reputation": "Observed"})
        for dom in sorted(set(self.domains)):
            items.append({"type": "domain", "value": dom, "occurrences": self.domains.count(dom), "reputation": "Observed"})
        for url in sorted(set(self.urls)):
            items.append({"type": "url", "value": url, "occurrences": self.urls.count(url), "reputation": "Observed"})
        for email in sorted(set(self.emails)):
            items.append({"type": "email", "value": email, "occurrences": self.emails.count(email), "reputation": "Observed"})
        for htype, hlist in self.hashes.items():
            for hval in sorted(set(hlist)):
                items.append({"type": htype, "value": hval, "occurrences": hlist.count(hval), "reputation": "Observed"})
        for ja3 in sorted(set(self.ja3_fingerprints)):
            items.append({"type": "ja3", "value": ja3, "occurrences": self.ja3_fingerprints.count(ja3), "reputation": "Observed"})
        for fn in sorted(set(self.file_names)):
            items.append({"type": "file_name", "value": fn, "occurrences": self.file_names.count(fn), "reputation": "Observed"})

        return {
            "ips": sorted(set(self.ips)),
            "domains": sorted(set(self.domains)),
            "urls": sorted(set(self.urls)),
            "emails": sorted(set(self.emails)),
            "hashes": {k: sorted(set(v)) for k, v in self.hashes.items()},
            "file_names": sorted(set(self.file_names)),
            "certificates": self.certificates,
            "user_agents": sorted(set(self.user_agents)),
            "ja3_fingerprints": sorted(set(self.ja3_fingerprints)),
            "registry_references": sorted(set(self.registry_references)),
            "cve_ids": sorted(set(self.cve_ids)),
            "items": items,
            "total_iocs": len(items),
        }


class IOCExtractor:
    def extract(
        self,
        packets: list[ParsedPacket],
        dns: DNSAnalysis | None = None,
        http: HTTPAnalysis | None = None,
        tls: TLSAnalysis | None = None,
    ) -> IOCData:
        ioc = IOCData()

        for pkt in packets:
            if pkt.src_ip:
                ioc.ips.append(pkt.src_ip)
            if pkt.dst_ip:
                ioc.ips.append(pkt.dst_ip)

            if pkt.raw_payload:
                payload_str = pkt.raw_payload.decode("utf-8", errors="ignore")
                ioc.ips.extend(IP_PATTERN.findall(payload_str))
                ioc.emails.extend(EMAIL_PATTERN.findall(payload_str))
                ioc.urls.extend(URL_PATTERN.findall(payload_str))
                ioc.domains.extend(DOMAIN_PATTERN.findall(payload_str))
                ioc.hashes["md5"].extend(HASH_MD5.findall(payload_str))
                ioc.hashes["sha1"].extend(HASH_SHA1.findall(payload_str))
                ioc.hashes["sha256"].extend(HASH_SHA256.findall(payload_str))
                ioc.registry_references.extend(REGISTRY_PATTERN.findall(payload_str))
                ioc.cve_ids.extend(CVE_PATTERN.findall(payload_str))

        if dns:
            ioc.domains.extend(dns.domain_frequency.keys())
            ioc.ips.extend(dns.resolved_ips)

        if http:
            ioc.urls.extend(http.urls)
            ioc.domains.extend(http.hosts)
            ioc.file_names.extend(http.file_names)
            ioc.user_agents.extend([ua for ua in http.user_agents if ua])

        if tls:
            ioc.domains.extend(tls.sni_list)
            ioc.certificates.extend(tls.certificates)
            if hasattr(tls, "ja3_fingerprints"):
                ioc.ja3_fingerprints.extend(getattr(tls, "ja3_fingerprints", []))

        # Filter private/reserved IPs from external IOC list
        ioc.ips = [ip for ip in ioc.ips if not _is_private_ip(ip)]

        return ioc


def _is_private_ip(ip: str | None) -> bool:
    if not ip or not isinstance(ip, str):
        return False
    parts = (ip or "").split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if a == 10:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 127:
        return True
    return False

