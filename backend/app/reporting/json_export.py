"""Schema-compliant indented JSON report generator for SOC PCAP Analyzer."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from app.reporting.formatters import build_export_filename, format_duration

logger = logging.getLogger(__name__)


def generate_json_export(analysis_id: str, data: dict, output_dir: Path) -> Path:
    """Generate structured, human-readable indented JSON report."""
    output_dir.mkdir(parents=True, exist_ok=True)

    username = data.get("owner_username", "analyst")
    inv_title = data.get("title") or data.get("filename", "investigation")
    filename_std = build_export_filename(username, inv_title, None, "json")
    
    filepath = output_dir / filename_std
    internal_filepath = output_dir / f"report_{analysis_id}.json"

    duration_sec = data.get("network", {}).get("duration_seconds", 0)

    structured_data = {
        "$schema": "https://soc-pcap-analyzer.local/schemas/v1/investigation.json",
        "investigation_id": analysis_id,
        "investigation": {
            "title": data.get("title", data.get("filename", "PCAP Investigation")),
            "filename": data.get("filename"),
            "owner": data.get("owner_username", "System"),
            "status": "completed",
            "pcap_hash_sha256": data.get("pcap_hash_sha256"),
            "file_size": data.get("file_size"),
            "packet_count": data.get("packet_count"),
            "capture_start": data.get("capture_start"),
            "capture_end": data.get("capture_end"),
        },
        "summary": {
            "executive_summary": data.get("executive_summary"),
            "duration_seconds": duration_sec,
            "duration_human": format_duration(duration_sec),
            "total_packets": data.get("network", {}).get("total_packets", 0),
            "total_bytes": data.get("network", {}).get("total_bytes", 0),
            "ai_summary": data.get("dashboard", {}).get("ai_summary", {}),
        },
        "risk": data.get("risk", {}),
        "findings": data.get("relational_findings", data.get("technical_findings", data.get("malware", {}).get("findings", []))),
        "incidents": data.get("incidents", []),
        "iocs": data.get("iocs", {}),
        "hosts": data.get("network", {}).get("hosts", data.get("network", {}).get("top_talkers", [])),
        "connections": data.get("network", {}).get("connections", []),
        "timeline": [
            {
                **ev,
                "duration_human": format_duration(ev.get("duration_seconds", 0))
            }
            for ev in data.get("timeline", [])
        ],
        "dns": data.get("dns", {}),
        "http": data.get("http", {}),
        "tls": data.get("tls", {}),
        "ftp": data.get("ftp", {}),
        "smtp": data.get("smtp", {}),
        "threat_intel": data.get("threat_intel", {}),
        "mitre_attack": data.get("mitre_attack", []),
        "recommendations": data.get("recommendations", []),
        "visibility_limitations": data.get("visibility_limitations", {}),
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(structured_data, f, indent=2, default=str)

    if filepath != internal_filepath:
        with open(internal_filepath, "w", encoding="utf-8") as f:
            json.dump(structured_data, f, indent=2, default=str)

    logger.info("JSON report generated: %s", filepath)
    return filepath
