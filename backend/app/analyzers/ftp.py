"""FTP analysis module."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.analyzers.base import PacketCaptureReader, ParsedPacket

logger = logging.getLogger(__name__)


@dataclass
class FTPAnalysis:
    commands: list[dict] = field(default_factory=list)
    user_commands: list[dict] = field(default_factory=list)
    pass_commands: list[dict] = field(default_factory=list)
    uploads: list[dict] = field(default_factory=list)
    downloads: list[dict] = field(default_factory=list)
    credential_exposures: list[dict] = field(default_factory=list)
    file_transfers: list[dict] = field(default_factory=list)
    risk_findings: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "commands": self.commands[:200],
            "user_commands": self.user_commands,
            "pass_commands": [{"timestamp": c["timestamp"], "src": c["src"], "user": c.get("user")} for c in self.pass_commands],
            "uploads": self.uploads,
            "downloads": self.downloads,
            "credential_exposures": self.credential_exposures,
            "file_transfers": self.file_transfers,
            "risk_findings": self.risk_findings,
            "total_commands": len(self.commands),
        }


class FTPAnalyzer:
    def analyze(self, file_path: Path, packets: list[ParsedPacket] | None = None) -> FTPAnalysis:
        if packets is None:
            packets = list(PacketCaptureReader(file_path).iter_packets())

        result = FTPAnalysis()
        current_user: str | None = None

        for pkt in packets:
            ftp = pkt.layers.get("ftp")
            if not ftp:
                continue

            request = ftp.get("request") or ftp.get("ftp_request") or ""
            response = ftp.get("response") or ftp.get("ftp_response") or ""
            request_str = str(request).strip()
            response_str = str(response).strip()

            entry = {
                "timestamp": pkt.timestamp,
                "request": request_str,
                "response": response_str,
                "src": pkt.src_ip,
                "dst": pkt.dst_ip,
            }
            result.commands.append(entry)

            req_upper = request_str.upper()
            if req_upper.startswith("USER "):
                current_user = request_str[5:].strip()
                user_entry = {**entry, "user": current_user}
                result.user_commands.append(user_entry)
            elif req_upper.startswith("PASS "):
                password = request_str[5:].strip()
                pass_entry = {**entry, "user": current_user, "password_length": len(password)}
                result.pass_commands.append(pass_entry)
                result.credential_exposures.append({
                    "timestamp": pkt.timestamp,
                    "user": current_user,
                    "src": pkt.src_ip,
                    "dst": pkt.dst_ip,
                    "severity": "High",
                    "reason": "FTP credentials transmitted in plaintext",
                })
                result.risk_findings.append({
                    "type": "credential_exposure",
                    "severity": "High",
                    "description": f"Plaintext FTP password for user '{current_user}' from {pkt.src_ip}",
                })
            elif req_upper.startswith("STOR "):
                filename = request_str[5:].strip()
                transfer = {**entry, "filename": filename, "direction": "upload"}
                result.uploads.append(transfer)
                result.file_transfers.append(transfer)
            elif req_upper.startswith("RETR "):
                filename = request_str[5:].strip()
                transfer = {**entry, "filename": filename, "direction": "download"}
                result.downloads.append(transfer)
                result.file_transfers.append(transfer)

        if result.credential_exposures:
            result.risk_findings.append({
                "type": "ftp_security",
                "severity": "Critical",
                "description": f"{len(result.credential_exposures)} plaintext credential transmission(s) detected",
            })

        return result
