"""File detection and hash calculation module."""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field

from app.analyzers.base import ParsedPacket

logger = logging.getLogger(__name__)

FILE_SIGNATURES = {
    "PE": (b"MZ", "Windows executable"),
    "ZIP": (b"PK\x03\x04", "ZIP archive"),
    "RAR": (b"Rar!", "RAR archive"),
    "ELF": (b"\x7fELF", "Linux executable"),
    "PDF": (b"%PDF", "PDF document"),
    "DOCX": (b"PK\x03\x04", "Office document (OOXML)"),
    "JS": (None, "JavaScript"),
    "PS1": (None, "PowerShell script"),
}

SCRIPT_PATTERNS = {
    "JS": re.compile(rb"(?:function\s|var\s|document\.|window\.)", re.I),
    "PS1": re.compile(rb"(?:Invoke-|Get-|Set-|powershell|IEX)", re.I),
}


@dataclass
class FileFinding:
    file_type: str
    description: str
    offset: int
    size: int
    md5: str
    sha1: str
    sha256: str
    packet_number: int

    def to_dict(self) -> dict:
        return {
            "file_type": self.file_type,
            "description": self.description,
            "offset": self.offset,
            "size": self.size,
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "packet_number": self.packet_number,
        }


class FileDetector:
    def detect(self, packets: list[ParsedPacket]) -> list[dict]:
        findings: list[FileFinding] = []
        seen_hashes: set[str] = set()

        for pkt in packets:
            if not pkt.raw_payload or len(pkt.raw_payload) < 4:
                continue

            payload = pkt.raw_payload
            detected_types: list[tuple[str, str]] = []

            for ftype, (magic, desc) in FILE_SIGNATURES.items():
                if magic and payload[:len(magic)] == magic:
                    detected_types.append((ftype, desc))
                elif not magic and ftype in SCRIPT_PATTERNS:
                    if SCRIPT_PATTERNS[ftype].search(payload[:4096]):
                        detected_types.append((ftype, desc))

            for ftype, desc in detected_types:
                # Extract up to 1MB for hashing
                chunk = payload[:1_048_576]
                md5 = hashlib.md5(chunk).hexdigest()
                if md5 in seen_hashes:
                    continue
                seen_hashes.add(md5)

                findings.append(FileFinding(
                    file_type=ftype,
                    description=desc,
                    offset=0,
                    size=len(chunk),
                    md5=md5,
                    sha1=hashlib.sha1(chunk).hexdigest(),
                    sha256=hashlib.sha256(chunk).hexdigest(),
                    packet_number=pkt.number,
                ))

        return [f.to_dict() for f in findings]
