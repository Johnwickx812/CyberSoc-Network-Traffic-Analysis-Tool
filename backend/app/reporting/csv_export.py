"""Multi-dataset CSV exporter for Excel, Pandas, and SIEM ingestion.

Generates 9 standardized CSV datasets:
1. findings.csv
2. iocs.csv
3. timeline.csv
4. connections.csv
5. dns.csv
6. http.csv
7. tls.csv
8. suricata_alerts.csv
9. sigma_matches.csv

Bundles them into a ZIP archive named according to the platform Export File Naming Convention:
<username>_<investigation_name>_<analysis_date>_<analysis_time>.zip
"""

from __future__ import annotations

import csv
import logging
import zipfile
from datetime import datetime
from pathlib import Path

from app.reporting.formatters import build_export_filename, format_duration

logger = logging.getLogger(__name__)


def generate_csv_export(analysis_id: str, report_data: dict, ioc_data: dict, output_dir: Path) -> dict[str, Path]:
    """Generate separate tabular CSV files and a bundled zip archive."""
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_files: dict[str, Path] = {}

    username = report_data.get("owner_username", "analyst")
    inv_title = report_data.get("title") or report_data.get("filename", "investigation")
    completed_at = datetime.now()

    # 1. Findings CSV
    findings_path = output_dir / f"findings_{analysis_id}.csv"
    with open(findings_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "rule_id", "title", "severity", "confidence", "confidence_score", "risk_score",
            "detection_type", "source_ip", "destination_ip", "destination_port",
            "mitre_technique_id", "analyst_explanation", "evidence", "recommended_action", "limitations"
        ])
        malware = report_data.get("malware", {})
        findings = report_data.get("relational_findings", report_data.get("technical_findings", malware.get("findings", [])))
        for item in findings:
            ev_str = " | ".join(item.get("evidence", [])) if isinstance(item.get("evidence"), list) else str(item.get("evidence", ""))
            writer.writerow([
                item.get("rule_id", "N/A"),
                item.get("title", item.get("finding", "")),
                item.get("severity", "Medium"),
                item.get("confidence", "Medium"),
                item.get("confidence_score", 0),
                item.get("risk_score", report_data.get("risk", {}).get("score", 0)),
                item.get("detection_type", "HEURISTIC"),
                item.get("source_ip", ""),
                item.get("destination_ip", ""),
                item.get("destination_port", ""),
                item.get("mitre_technique_id", ""),
                item.get("analyst_explanation", item.get("plain_summary", "")),
                ev_str,
                item.get("recommended_action", ""),
                item.get("limitations", "N/A"),
            ])
    generated_files["findings.csv"] = findings_path

    # 2. IOCs CSV
    ioc_path = output_dir / f"iocs_{analysis_id}.csv"
    with open(ioc_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "value", "occurrences", "first_seen", "last_seen", "reputation", "context"])
        for item in ioc_data.get("items", []):
            writer.writerow([
                item.get("type", ""),
                item.get("value", ""),
                item.get("occurrences", 1),
                item.get("first_seen", ""),
                item.get("last_seen", ""),
                item.get("reputation", "Unknown"),
                item.get("context", ""),
            ])
        if not ioc_data.get("items"):
            for ip in ioc_data.get("ips", []):
                writer.writerow(["ip", ip, 1, "", "", "Unknown", ""])
            for domain in ioc_data.get("domains", []):
                writer.writerow(["domain", domain, 1, "", "", "Unknown", ""])
            for url in ioc_data.get("urls", []):
                writer.writerow(["url", url, 1, "", "", "Unknown", ""])
    generated_files["iocs.csv"] = ioc_path

    # 3. Timeline CSV
    timeline_path = output_dir / f"timeline_{analysis_id}.csv"
    with open(timeline_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "event_type", "summary", "source_ip", "destination_ip", "duration_seconds", "duration_human", "is_suspicious"])
        for ev in report_data.get("timeline", []):
            dur_sec = ev.get("duration_seconds", 0)
            writer.writerow([
                ev.get("timestamp", ""),
                ev.get("type", ev.get("event_type", "")),
                ev.get("summary", ""),
                ev.get("src_ip", ev.get("source_ip", "")),
                ev.get("dst_ip", ev.get("destination_ip", "")),
                dur_sec,
                format_duration(dur_sec),
                ev.get("is_suspicious", False),
            ])
    generated_files["timeline.csv"] = timeline_path

    # 4. Connections CSV
    conn_path = output_dir / f"connections_{analysis_id}.csv"
    with open(conn_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["source_ip", "source_port", "destination_ip", "destination_port", "protocol", "packets", "bytes", "duration_seconds", "duration_human", "suspicion_flags"])
        conns = report_data.get("network", {}).get("connections", [])
        for c in conns:
            dur_sec = c.get("duration_seconds", 0.0)
            flags = " | ".join(c.get("suspicion_flags", [])) if c.get("suspicion_flags") else ""
            writer.writerow([
                c.get("source_ip", ""),
                c.get("source_port", ""),
                c.get("destination_ip", ""),
                c.get("destination_port", ""),
                c.get("protocol", ""),
                c.get("packets", 1),
                c.get("bytes", 0),
                dur_sec,
                format_duration(dur_sec),
                flags,
            ])
    generated_files["connections.csv"] = conn_path

    # 5. DNS Activity CSV
    dns_path = output_dir / f"dns_{analysis_id}.csv"
    with open(dns_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "query_count", "suspicious"])
        dns_data = report_data.get("dns", {})
        top_domains = dns_data.get("top_queried_domains", [])
        if isinstance(top_domains, list):
            for d in top_domains:
                if isinstance(d, dict):
                    writer.writerow([d.get("domain"), d.get("count", 1), d.get("suspicious", False)])
                elif isinstance(d, (tuple, list)):
                    writer.writerow([d[0], d[1], False])
                else:
                    writer.writerow([str(d), 1, False])
    generated_files["dns.csv"] = dns_path

    # 6. HTTP Activity CSV
    http_path = output_dir / f"http_{analysis_id}.csv"
    with open(http_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["method", "host", "url", "user_agent", "status_code"])
        http_data = report_data.get("http", {})
        for req in http_data.get("requests", [])[:500]:
            writer.writerow([
                req.get("method", ""),
                req.get("host", ""),
                req.get("url", ""),
                req.get("user_agent", ""),
                req.get("status_code", ""),
            ])
    generated_files["http.csv"] = http_path

    # 7. TLS Activity CSV
    tls_path = output_dir / f"tls_{analysis_id}.csv"
    with open(tls_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["sni", "client_ip", "server_ip", "version", "ja3_fingerprint"])
        tls_data = report_data.get("tls", {})
        for item in tls_data.get("sni_list", []):
            if isinstance(item, str):
                item = {"sni": item}
            writer.writerow([
                item.get("sni", item.get("server", "")),
                item.get("client", ""),
                item.get("server", ""),
                item.get("version", "TLS 1.2/1.3"),
                item.get("ja3", "N/A"),
            ])
    generated_files["tls.csv"] = tls_path

    # 8. Suricata Alerts CSV
    suricata_path = output_dir / f"suricata_alerts_{analysis_id}.csv"
    with open(suricata_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["signature_id", "signature", "category", "severity", "source_ip", "source_port", "destination_ip", "destination_port", "timestamp"])
        for f_item in findings:
            if f_item.get("detection_type") == "SURICATA" or "SURICATA" in str(f_item.get("rule_id", "")):
                writer.writerow([
                    f_item.get("rule_id", "N/A"),
                    f_item.get("title", f_item.get("finding", "")),
                    f_item.get("category", "Alert"),
                    f_item.get("severity", "Medium"),
                    f_item.get("source_ip", ""),
                    "",
                    f_item.get("destination_ip", ""),
                    f_item.get("destination_port", ""),
                    f_item.get("timestamp", ""),
                ])
    generated_files["suricata_alerts.csv"] = suricata_path

    # 9. Sigma Matches CSV
    sigma_path = output_dir / f"sigma_matches_{analysis_id}.csv"
    with open(sigma_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["rule_id", "title", "level", "category", "matches_count", "timestamp"])
        for f_item in findings:
            if f_item.get("detection_type") == "SIGMA" or "SIGMA" in str(f_item.get("rule_id", "")):
                writer.writerow([
                    f_item.get("rule_id", "N/A"),
                    f_item.get("title", f_item.get("finding", "")),
                    f_item.get("severity", "Medium"),
                    f_item.get("category", "Match"),
                    1,
                    f_item.get("timestamp", ""),
                ])
    generated_files["sigma_matches.csv"] = sigma_path

    # Standardized ZIP Archive
    zip_filename = build_export_filename(username, inv_title, completed_at, "zip")
    zip_path = output_dir / zip_filename
    
    # Also save internal reference zip
    internal_zip_path = output_dir / f"investigation_csvs_{analysis_id}.zip"
    
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zip_f:
        for arc_name, p in generated_files.items():
            zip_f.write(p, arcname=arc_name)

    # Duplicate to internal reference path for simple route lookup
    if zip_path != internal_zip_path:
        import shutil
        shutil.copy2(zip_path, internal_zip_path)

    generated_files["zip"] = zip_path
    generated_files["iocs"] = ioc_path

    logger.info("CSV reports & ZIP bundle generated successfully: %s", zip_filename)
    return generated_files
