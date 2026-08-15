"""Security utilities for safe file handling."""

import re
from pathlib import Path


def sanitize_filename(filename: str) -> str:
    """Remove path traversal and dangerous characters from filename."""
    name = Path(filename).name
    name = re.sub(r"[^\w.\-]", "_", name)
    name = name.lstrip(".")
    if not name:
        raise ValueError("Invalid filename")
    return name


def is_safe_path(base: Path, target: Path) -> bool:
    """Ensure target path stays within base directory."""
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False
