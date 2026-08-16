"""HTTP analysis module."""

from __future__ import annotations

import logging
import re
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)

SUSPICIOUS_URL_PATTERNS = [
    re.compile(r"cmd\s*=", re.I),
    re.compile(r"exec\s*=", re.I),
    re.compile(r"eval\s*\(", re.I),
    re.compile(r"base64", re.I),
    re.compile(r"\.php\?", re.I),
    re.compile(r"/shell", re.I),
    re.compile(r"webshell", re.I),
    re.compile(r"passwd|password|credential", re.I),
    re.compile(r"%[0-9a-f]{2}", re.I),
]

WEBSHELL_INDICATORS = ["c99", "r57", "wso", "b374k", "cmd.jsp", "shell.php"]


@dataclass
class HTTPAnalysis:
    get_requests: list[dict] = field(default_factory=list)
    post_requests: list[dict] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    user_agents: list[str] = field(default_factory=list)
    referrers: list[str] = field(default_factory=list)
    downloads: list[dict] = field(default_factory=list)
    file_names: list[str] = field(default_factory=list)
    content_types: list[str] = field(default_factory=list)
    status_codes: dict[str, int] = field(default_factory=dict)
    suspicious_urls: list[dict] = field(default_factory=list)
    encoded_urls: list[str] = field(default_factory=list)
    random_paths: list[str] = field(default_factory=list)
    payload_downloads: list[dict] = field(default_factory=list)
    credential_transmissions: list[dict] = field(default_factory=list)
    webshell_indicators: list[dict] = field(default_factory=list)
    command_execution: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        all_reqs = self.get_requests + self.post_requests
        return {
            "all_requests": all_reqs[:500],
            "get_requests": self.get_requests[:200],
            "post_requests": self.post_requests[:200],
            "hosts": sorted(set(self.hosts)),
            "urls": self.urls[:200],
            "user_agents": sorted(set(self.user_agents)),
            "referrers": sorted(set(self.referrers)),
            "downloads": self.downloads[:100],
            "file_names": sorted(set(self.file_names)),
            "content_types": sorted(set(self.content_types)),
            "status_codes": self.status_codes,
            "suspicious_urls": self.suspicious_urls,
            "encoded_urls": sorted(set(self.encoded_urls)),
            "random_paths": sorted(set(self.random_paths)),
            "payload_downloads": self.payload_downloads,
            "credential_transmissions": self.credential_transmissions,
            "webshell_indicators": self.webshell_indicators,
            "command_execution": self.command_execution,
            "total_requests": len(self.get_requests) + len(self.post_requests),
        }


class HTTPAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> HTTPAnalysis:
        if packets is None:
            packets = list(PacketCaptureReader(file_path).iter_packets())

        result = HTTPAnalysis()
        status_counter: Counter = Counter()

        for pkt in packets:
            http = pkt.layers.get("http")
            if not http:
                continue

            method = http.get("request_method") or http.get("http_request_method")
            uri = http.get("request_uri") or http.get("http_request_uri") or ""
            host = http.get("host") or http.get("http_host") or ""
            ua = http.get("user_agent") or http.get("http_user_agent") or ""
            referer = http.get("referer") or http.get("http_referer") or ""
            content_type = http.get("content_type") or http.get("http_content_type") or ""
            response_code = http.get("response_code") or http.get("http_response_code") or ""

            entry = {
                "timestamp": pkt.timestamp,
                "method": str(method),
                "uri": str(uri),
                "host": str(host),
                "src": pkt.src_ip,
                "dst": pkt.dst_ip,
            }

            if method and "GET" in str(method).upper():
                result.get_requests.append(entry)
            elif method and "POST" in str(method).upper():
                result.post_requests.append(entry)

            if host:
                result.hosts.append(str(host))
            if uri:
                full_url = f"http://{host}{uri}" if host else str(uri)
                result.urls.append(full_url)
                self._check_suspicious(result, full_url, entry)
            if ua:
                result.user_agents.append(str(ua))
            if referer:
                result.referrers.append(str(referer))
            if content_type:
                result.content_types.append(str(content_type))
                if any(t in str(content_type).lower() for t in
                       ["octet-stream", "exe", "zip", "x-msdownload", "javascript"]):
                    result.downloads.append({
                        "url": f"http://{host}{uri}",
                        "content_type": str(content_type),
                        "timestamp": pkt.timestamp,
                    })
                    result.payload_downloads.append({
                        "url": f"http://{host}{uri}",
                        "content_type": str(content_type),
                        "reason": "Potential payload download based on content type",
                    })
            if response_code:
                status_counter[str(response_code)] += 1

            # Extract filename from URI
            if uri:
                uri_str = str(uri) if uri is not None else ""
                path = (uri_str or "").split("?")[0]
                fname = (path or "").rsplit("/", 1)[-1]
                if "." in fname and len(fname) < 100:
                    result.file_names.append(fname)

        result.status_codes = dict(status_counter)
        return result

    def _check_suspicious(self, result: HTTPAnalysis, url: str, entry: dict) -> None:
        parsed = urllib.parse.urlparse(url)
        path = parsed.path

        if len(path) > 80 and re.search(r"[a-f0-9]{20,}", path):
            result.random_paths.append(path)

        encoded_pct = len(re.findall(r"%[0-9a-f]{2}", url, re.I))
        if encoded_pct > 5:
            result.encoded_urls.append(url)

        for pattern in SUSPICIOUS_URL_PATTERNS:
            if pattern.search(url):
                finding = {"url": url, "pattern": pattern.pattern, **entry}
                result.suspicious_urls.append(finding)
                if "cmd" in pattern.pattern or "exec" in pattern.pattern:
                    result.command_execution.append(finding)
                if "passwd" in pattern.pattern or "credential" in pattern.pattern:
                    result.credential_transmissions.append(finding)
                break

        for indicator in WEBSHELL_INDICATORS:
            if indicator in url.lower():
                result.webshell_indicators.append({
                    "url": url,
                    "indicator": indicator,
                    "reason": "Known webshell path pattern",
                })
