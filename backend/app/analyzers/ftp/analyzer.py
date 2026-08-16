"""FTP analysis module. Extracts commands, credentials, transfers, and validates authentication state."""

from __future__ import annotations

import logging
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
        
        # Track pending login credentials by flow key to correlate responses
        pending_logins: dict[tuple[str, str], dict] = {}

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

            flow_key = (pkt.src_ip or "unknown", pkt.dst_ip or "unknown")
            reverse_flow_key = (pkt.dst_ip or "unknown", pkt.src_ip or "unknown")

            req_upper = request_str.upper()
            
            # Extract request commands
            if req_upper.startswith("USER "):
                current_user = request_str[5:].strip()
                user_entry = {**entry, "user": current_user}
                result.user_commands.append(user_entry)
                
            elif req_upper.startswith("PASS "):
                password = request_str[5:].strip()
                pass_entry = {**entry, "user": current_user, "password_length": len(password)}
                result.pass_commands.append(pass_entry)
                
                # Create a pending exposure entry. Do NOT assume credentials are valid yet.
                pending_logins[flow_key] = {
                    "timestamp": pkt.timestamp,
                    "user": current_user,
                    "src": pkt.src_ip,
                    "dst": pkt.dst_ip,
                    "auth_verified": False,
                    "response": response_str,
                    "reason": "Plaintext FTP credential observed (validity unverified)",
                }
                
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

            # Analyze responses to verify login status (230 implies login success)
            # Response may exist in the request packet or a standalone server response packet
            has_auth_success = "230" in response_str or "logged in" in response_str.lower()
            
            # Check for success in the active flow
            if flow_key in pending_logins and has_auth_success:
                pending_logins[flow_key]["auth_verified"] = True
                pending_logins[flow_key]["reason"] = "Valid plaintext FTP credential observed (login confirmed by server 230 response)"
                
            # Check for success in the reverse flow if response is on reverse channel
            if reverse_flow_key in pending_logins and has_auth_success:
                pending_logins[reverse_flow_key]["auth_verified"] = True
                pending_logins[reverse_flow_key]["reason"] = "Valid plaintext FTP credential observed (login confirmed by server 230 response)"

        # Save all credential exposures with correct validation status
        for flow, exposure in pending_logins.items():
            result.credential_exposures.append(exposure)
            
            severity = "Critical" if exposure["auth_verified"] else "High"
            desc_prefix = "Confirmed valid plaintext FTP password" if exposure["auth_verified"] else "Plaintext FTP password (unverified login)"
            
            result.risk_findings.append({
                "type": "credential_exposure",
                "severity": severity,
                "description": f"{desc_prefix} for user '{exposure['user']}' from {exposure['src']}",
                "auth_verified": exposure["auth_verified"],
            })

        if result.credential_exposures:
            confirmed_count = sum(1 for e in result.credential_exposures if e["auth_verified"])
            desc = f"{len(result.credential_exposures)} plaintext credential transmission(s) detected ({confirmed_count} verified successful)"
            result.risk_findings.append({
                "type": "ftp_security",
                "severity": "Critical" if confirmed_count > 0 else "High",
                "description": desc,
            })

        return result
