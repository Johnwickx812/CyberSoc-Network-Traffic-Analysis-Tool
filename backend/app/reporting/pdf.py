"""PDF report generation using ReportLab."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

logger = logging.getLogger(__name__)


def generate_pdf_report(analysis_id: str, data: dict, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    filepath = output_dir / f"report_{analysis_id}.pdf"

    doc = SimpleDocTemplate(str(filepath), pagesize=letter, topMargin=0.75 * inch)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("Title", parent=styles["Heading1"], fontSize=18, spaceAfter=20)
    heading_style = ParagraphStyle("Heading", parent=styles["Heading2"], fontSize=14, spaceAfter=10)
    body_style = styles["Normal"]

    elements = []
    elements.append(Paragraph("SOC PCAP Analysis Report", title_style))
    elements.append(Paragraph(f"Analysis ID: {analysis_id}", body_style))
    elements.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", body_style))
    elements.append(Spacer(1, 0.3 * inch))

    # Executive Summary
    elements.append(Paragraph("Executive Summary", heading_style))
    summary = data.get("executive_summary", "No summary available.")
    elements.append(Paragraph(summary, body_style))
    elements.append(Spacer(1, 0.2 * inch))

    # Risk Score
    risk = data.get("risk", {})
    if risk:
        elements.append(Paragraph("Risk Assessment", heading_style))
        risk_data = [
            ["Risk Score", f"{risk.get('score', 0):.0f}/100"],
            ["Classification", risk.get("classification", "N/A")],
        ]
        table = Table(risk_data, colWidths=[2 * inch, 3 * inch])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(table)
        elements.append(Spacer(1, 0.2 * inch))

    # Network Overview
    network = data.get("network", {})
    if network:
        elements.append(Paragraph("Network Overview", heading_style))
        net_data = [
            ["Total Packets", str(network.get("total_packets", 0))],
            ["Total Bytes", f"{network.get('total_bytes', 0):,}"],
            ["Duration", f"{network.get('duration_seconds', 0):.1f}s"],
            ["Unique Hosts", str(network.get("unique_hosts_count", 0))],
        ]
        table = Table(net_data, colWidths=[2 * inch, 3 * inch])
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(table)
        elements.append(Spacer(1, 0.2 * inch))

    # Malware Findings
    malware = data.get("malware", {})
    findings = malware.get("findings", [])[:10]
    if findings:
        elements.append(Paragraph("Key Findings", heading_style))
        for f in findings:
            elements.append(Paragraph(
                f"<b>[{f.get('confidence', 'Low')}]</b> {f.get('category', '')}: {f.get('description', '')}",
                body_style,
            ))
        elements.append(Spacer(1, 0.2 * inch))

    # IOCs
    iocs = data.get("iocs", {})
    if iocs:
        elements.append(Paragraph("Indicators of Compromise", heading_style))
        ioc_summary = (
            f"IPs: {len(iocs.get('ips', []))} | Domains: {len(iocs.get('domains', []))} | "
            f"URLs: {len(iocs.get('urls', []))} | Emails: {len(iocs.get('emails', []))}"
        )
        elements.append(Paragraph(ioc_summary, body_style))

    doc.build(elements)
    logger.info("PDF report generated: %s", filepath)
    return filepath


def generate_json_report(analysis_id: str, data: dict, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    filepath = output_dir / f"report_{analysis_id}.json"
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2, default=str)
    return filepath


def generate_csv_report(analysis_id: str, iocs: dict, output_dir: Path) -> Path:
    import csv

    output_dir.mkdir(parents=True, exist_ok=True)
    filepath = output_dir / f"iocs_{analysis_id}.csv"
    with open(filepath, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "value"])
        for ip in iocs.get("ips", []):
            writer.writerow(["ip", ip])
        for domain in iocs.get("domains", []):
            writer.writerow(["domain", domain])
        for url in iocs.get("urls", []):
            writer.writerow(["url", url])
        for email in iocs.get("emails", []):
            writer.writerow(["email", email])
    return filepath
