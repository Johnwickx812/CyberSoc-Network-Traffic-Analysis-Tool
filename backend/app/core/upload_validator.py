"""PCAP file upload validation."""

import logging
import struct
from pathlib import Path

from fastapi import HTTPException, UploadFile

from app.config import Settings
from app.core.security import sanitize_filename

logger = logging.getLogger(__name__)

PCAP_MAGIC = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_SWAPPED = b"\xa1\xb2\xc3\xd4"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class UploadValidationError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def validate_extension(filename: str, settings: Settings) -> str:
    ext = Path(filename).suffix.lower()
    if ext not in settings.allowed_extensions:
        raise UploadValidationError(
            f"Unsupported file type '{ext}'. Allowed: {', '.join(settings.allowed_extensions)}"
        )
    return ext


def validate_pcap_header(data: bytes) -> None:
    """Validate PCAP/PCAPNG magic bytes."""
    if len(data) < 4:
        raise UploadValidationError("File is too small or corrupted")
    if data[:4] not in (PCAP_MAGIC, PCAP_MAGIC_SWAPPED, PCAPNG_MAGIC):
        raise UploadValidationError(
            "Invalid PCAP/PCAPNG format. File header does not match expected magic bytes."
        )


async def validate_upload(file: UploadFile, settings: Settings) -> tuple[str, bytes]:
    if not file.filename:
        raise UploadValidationError("No filename provided")

    safe_name = sanitize_filename(file.filename)
    validate_extension(safe_name, settings)

    content = await file.read()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(content) == 0:
        raise UploadValidationError("Empty file uploaded")
    if len(content) > max_bytes:
        raise UploadValidationError(
            f"File exceeds maximum size of {settings.max_upload_size_mb} MB",
            status_code=413,
        )

    validate_pcap_header(content[:24])
    return safe_name, content
