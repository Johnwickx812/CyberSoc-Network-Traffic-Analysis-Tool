"""Timeline generation module."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from app.analyzers.base import ParsedPacket
from app.analyzers.dns import DNSAnalysis
from app.analyzers.ftp import FTPAnalysis
from app.analyzers.http import HTTPAnalysis
from app.analyzers.tls import TLSAnalysis

logger = logging.getLogger(__name__)


@dataclass
class TimelineEvent:
    timestamp: float
    time_str: str
    protocol: str
    source: str | None
    destination: str | None
    event: str
    severity: str

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "time_str": self.time_str,
            "protocol": self.protocol,
            "source": self.source,
            "destination": self.destination,
            "event": self.event,
            "severity": self.severity,
        }


class TimelineGenerator:
    def generate(
        self,
        packets: list[ParsedPacket],
        dns: DNSAnalysis | None = None,
        http: HTTPAnalysis | None = None,
        tls: TLSAnalysis | None = None,
        ftp: FTPAnalysis | None = None,
    ) -> list[dict]:
        events: list[TimelineEvent] = []

        if dns:
            for q in dns.queries[:200]:
                events.append(TimelineEvent(
                    timestamp=q["timestamp"],
                    time_str=_fmt_time(q["timestamp"]),
                    protocol="DNS",
                    source=q.get("src"),
                    destination=q.get("dst"),
                    event=f"DNS Query: {q['domain']}",
                    severity="Informational",
                ))

        if http:
            for req in http.get_requests[:100]:
                events.append(TimelineEvent(
                    timestamp=req["timestamp"],
                    time_str=_fmt_time(req["timestamp"]),
                    protocol="HTTP",
                    source=req.get("src"),
                    destination=req.get("dst"),
                    event=f"HTTP GET {req.get('uri', '')[:80]}",
                    severity="Informational",
                ))
            for req in http.post_requests[:100]:
                events.append(TimelineEvent(
                    timestamp=req["timestamp"],
                    time_str=_fmt_time(req["timestamp"]),
                    protocol="HTTP",
                    source=req.get("src"),
                    destination=req.get("dst"),
                    event=f"HTTP POST {req.get('uri', '')[:80]}",
                    severity="Low",
                ))
            for sus in http.suspicious_urls[:50]:
                events.append(TimelineEvent(
                    timestamp=sus.get("timestamp", 0),
                    time_str=_fmt_time(sus.get("timestamp", 0)),
                    protocol="HTTP",
                    source=sus.get("src"),
                    destination=sus.get("dst"),
                    event=f"Suspicious URL: {sus.get('url', '')[:60]}",
                    severity="High",
                ))

        if tls:
            for session in tls.tls_sessions[:100]:
                events.append(TimelineEvent(
                    timestamp=session["timestamp"],
                    time_str=_fmt_time(session["timestamp"]),
                    protocol="TLS",
                    source=session.get("src"),
                    destination=session.get("dst"),
                    event=f"TLS Session SNI: {session.get('sni', 'unknown')}",
                    severity="Informational",
                ))

        if ftp:
            for cred in ftp.credential_exposures[:50]:
                events.append(TimelineEvent(
                    timestamp=cred["timestamp"],
                    time_str=_fmt_time(cred["timestamp"]),
                    protocol="FTP",
                    source=cred.get("src"),
                    destination=cred.get("dst"),
                    event=f"FTP Credential Exposure (user: {cred.get('user', 'unknown')})",
                    severity="Critical",
                ))
            for upload in ftp.uploads[:50]:
                events.append(TimelineEvent(
                    timestamp=upload["timestamp"],
                    time_str=_fmt_time(upload["timestamp"]),
                    protocol="FTP",
                    source=upload.get("src"),
                    destination=upload.get("dst"),
                    event=f"FTP Upload: {upload.get('filename', '')}",
                    severity="Medium",
                ))

        events.sort(key=lambda e: e.timestamp)
        return [e.to_dict() for e in events[:1000]]


def _fmt_time(ts: float) -> str:
    if not ts:
        return "00:00:00"
    try:
        return datetime.utcfromtimestamp(ts).strftime("%H:%M:%S")
    except (OSError, ValueError):
        return "00:00:00"
