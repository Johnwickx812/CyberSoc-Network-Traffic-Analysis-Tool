"""Formatting utilities for durations, file sizes, and export file names across SOC PCAP Analyzer."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def format_duration(seconds: float | int | None) -> str:
    """Format duration in seconds into both raw seconds and human-readable format.
    
    Examples:
        234567 -> "234567 sec (2 days 17 hours 9 minutes 27 seconds)"
        3600 -> "3600 sec (1 hour)"
        86400 -> "86400 sec (1 day)"
        0 -> "0 sec (0 seconds)"
    """
    if seconds is None:
        return "0 sec (0 seconds)"
    
    try:
        sec = int(round(float(seconds)))
    except Exception:
        return "0 sec (0 seconds)"
        
    if sec <= 0:
        return "0 sec (0 seconds)"

    days = sec // 86400
    rem = sec % 86400
    hours = rem // 3600
    rem = rem % 3600
    minutes = rem // 60
    secs = rem % 60

    units = []
    if days > 0:
        units.append(f"{days} day" if days == 1 else f"{days} days")
    if hours > 0:
        units.append(f"{hours} hour" if hours == 1 else f"{hours} hours")
    if minutes > 0:
        units.append(f"{minutes} minute" if minutes == 1 else f"{minutes} minutes")
    if secs > 0 or not units:
        units.append(f"{secs} second" if secs == 1 else f"{secs} seconds")

    human = " ".join(units)
    return f"{sec} sec ({human})"


def sanitize_filename_part(text: str | None, default: str = "investigation") -> str:
    """Sanitize string for inclusion in export filenames."""
    if not text:
        return default
    text_str = str(text) if text is not None else ""
    # If text has a file extension, remove it
    if "." in text_str:
        text_str = text_str.rsplit(".", 1)[0]
    # Replace spaces, hyphens, underscores with a single underscore
    cleaned = re.sub(r'[\s\-_]+', '_', text_str.strip())
    # Keep only alphanumeric and underscore
    cleaned = re.sub(r'[^a-zA-Z0-9_]', '', cleaned)
    cleaned = cleaned.strip('_')
    return cleaned if cleaned else default


def build_export_filename(
    username: str | None,
    title_or_filename: str | None,
    completed_at: datetime | None,
    extension: str,
) -> str:
    """Generate standardized export filename matching convention:
    <username>_<investigation_name>_<analysis_date>_<analysis_time>.<ext>
    """
    user_part = sanitize_filename_part(username, default="analyst").lower()
    inv_part = sanitize_filename_part(title_or_filename, default="investigation").lower()
    
    dt = completed_at or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
        
    date_str = dt.strftime("%Y-%m-%d")
    time_str = dt.strftime("%H-%M-%S")
    
    clean_ext = (extension or "dat").lstrip(".")
    return f"{user_part}_{inv_part}_{date_str}_{time_str}.{clean_ext}"


def format_bytes(bytes_count: int | float | None) -> str:
    """Format byte count into human readable unit string."""
    if not bytes_count or bytes_count <= 0:
        return "0 B"
    import math
    k = 1024
    sizes = ["B", "KB", "MB", "GB", "TB"]
    try:
        i = int(math.floor(math.log(bytes_count) / math.log(k)))
        val = bytes_count / math.pow(k, i)
        return f"{val:.2f} {sizes[i]}"
    except Exception:
        return f"{bytes_count} B"
