"""SMTP analysis module. Extracts SMTP headers, commands, attachments, phishing indicators, and checks encryption."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)

PHISHING_KEYWORDS = [
    "urgent", "verify", "account suspended", "click here", "password expired",
    "wire transfer", "invoice", "confidential", "action required",
]

SUSPICIOUS_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".hta", ".iso"}


@dataclass
class SMTPAnalysis:
    senders: list[str] = field(default_factory=list)
    recipients: list[str] = field(default_factory=list)
    subjects: list[str] = field(default_factory=list)
    attachments: list[dict] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    phishing_indicators: list[dict] = field(default_factory=list)
    suspicious_attachments: list[dict] = field(default_factory=list)
    credential_harvesting: list[dict] = field(default_factory=list)
    messages: list[dict] = field(default_factory=list)
    ehlo_helo: list[str] = field(default_factory=list)
    message_ids: list[str] = field(default_factory=list)
    reply_tos: list[str] = field(default_factory=list)
    encryption_detected: bool = False

    def to_dict(self) -> dict:
        return {
            "senders": sorted(set(self.senders)),
            "recipients": sorted(set(self.recipients)),
            "subjects": self.subjects[:100],
            "attachments": self.attachments,
            "urls": sorted(set(self.urls)),
            "phishing_indicators": self.phishing_indicators,
            "suspicious_attachments": self.suspicious_attachments,
            "credential_harvesting": self.credential_harvesting,
            "messages": self.messages[:100],
            "ehlo_helo": sorted(set(self.ehlo_helo)),
            "message_ids": sorted(set(self.message_ids)),
            "reply_tos": sorted(set(self.reply_tos)),
            "encryption_detected": self.encryption_detected,
            "total_messages": len(self.messages),
        }


class SMTPAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> SMTPAnalysis:
        if packets is None:
            packets = list(PacketCaptureReader(file_path).iter_packets())

        result = SMTPAnalysis()
        current_msg: dict = {}

        for pkt in packets:
            smtp = pkt.layers.get("smtp")
            if not smtp:
                # Check for TLS handshake on mail ports (25, 465, 587) indicating encrypted mail traffic
                tls = pkt.layers.get("tls") or pkt.layers.get("ssl")
                if tls and pkt.dst_port in (25, 465, 587):
                    result.encryption_detected = True
                continue

            for key, value in smtp.items():
                val_str = str(value).strip()
                key_lower = key.lower()

                # EHLO / HELO
                if "helo" in key_lower or "ehlo" in key_lower:
                    result.ehlo_helo.append(val_str)

                # Message-ID
                elif "message_id" in key_lower or "message-id" in key_lower:
                    result.message_ids.append(val_str)
                    current_msg["message_id"] = val_str

                # Reply-To
                elif "reply_to" in key_lower or "reply-to" in key_lower:
                    result.reply_tos.append(val_str)
                    current_msg["reply_to"] = val_str

                # Senders
                elif "mail_from" in key_lower or key_lower.endswith("from"):
                    result.senders.append(val_str)
                    current_msg["sender"] = val_str

                # Recipients
                elif "rcpt_to" in key_lower or "rcpt" in key_lower:
                    result.recipients.append(val_str)
                    current_msg.setdefault("recipients", []).append(val_str)

                # Subjects
                elif "subject" in key_lower:
                    result.subjects.append(val_str)
                    current_msg["subject"] = val_str
                    for kw in PHISHING_KEYWORDS:
                        if kw in val_str.lower():
                            result.phishing_indicators.append({
                                "subject": val_str,
                                "keyword": kw,
                                "reason": f"Phishing keyword '{kw}' in subject",
                            })

                # Check STARTTLS command
                elif "starttls" in key_lower or "tls" in val_str.lower():
                    result.encryption_detected = True

            # Check payload for URLs and attachments
            if pkt.raw_payload:
                payload_str = pkt.raw_payload.decode("utf-8", errors="ignore")
                urls = re.findall(r"https?://[^\s<>\"']+", payload_str)
                for url in urls:
                    result.urls.append(url)
                    if any(kw in url.lower() for kw in ["login", "signin", "verify", "account"]):
                        result.credential_harvesting.append({
                            "url": url,
                            "reason": "URL contains credential harvesting keywords",
                        })

                attachments = re.findall(r'filename="([^"]+)"', payload_str, re.I)
                for att in attachments:
                    att_entry = {"filename": att, "timestamp": pkt.timestamp}
                    att_str = str(att) if att is not None else ""
                    ext = "." + att_str.rsplit(".", 1)[-1].lower() if "." in att_str else ""
                    if ext in SUSPICIOUS_EXTENSIONS:
                        result.suspicious_attachments.append({
                            **att_entry,
                            "reason": f"Suspicious attachment extension: {ext}",
                        })

            if current_msg:
                result.messages.append({**current_msg, "timestamp": pkt.timestamp})
                current_msg = {}

        return result
