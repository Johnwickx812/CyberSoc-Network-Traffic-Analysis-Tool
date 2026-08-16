"""Professional SOC investigation PDF report generator using ReportLab."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.reporting.formatters import build_export_filename, format_bytes, format_duration

logger = logging.getLogger(__name__)


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas to dynamically compute total pages (Page X of Y) and skip cover page headers/footers."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count: int):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))

        # Header (pages 2+)
        if self._pageNumber > 1:
            self.drawString(54, 11 * 72 - 36, "SOC NETWORK INVESTIGATION REPORT — CONFIDENTIAL FORENSIC EVIDENCE")
            self.setStrokeColor(colors.HexColor("#cbd5e1"))
            self.setLineWidth(0.5)
            self.line(54, 11 * 72 - 42, 8.5 * 72 - 54, 11 * 72 - 42)

        # Footer (pages 2+)
        if self._pageNumber > 1:
            footer_text = f"Page {self._pageNumber} of {page_count}"
            self.drawRightString(8.5 * 72 - 54, 36, footer_text)
            self.drawString(54, 36, "CONFIDENTIAL & IMMUTABLE — FOR SYSTEM / SOC AUDIT USE ONLY")
            self.setStrokeColor(colors.HexColor("#cbd5e1"))
            self.setLineWidth(0.5)
            self.line(54, 48, 8.5 * 72 - 54, 48)
            
        self.restoreState()


def generate_pdf_report(analysis_id: str, data: dict, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    
    username = data.get("owner_username", "analyst")
    inv_title = data.get("title") or data.get("filename", "investigation")
    std_filename = build_export_filename(username, inv_title, None, "pdf")
    
    filepath = output_dir / std_filename
    internal_filepath = output_dir / f"report_{analysis_id}.pdf"

    doc = SimpleDocTemplate(
        str(filepath),
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54,
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=28,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=10,
    )

    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=colors.HexColor("#0284c7"),
        spaceBefore=14,
        spaceAfter=6,
        keepWithNext=True,
    )

    body_style = ParagraphStyle(
        "BodyDark",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#334155"),
    )

    body_bold = ParagraphStyle(
        "BodyBold",
        parent=body_style,
        fontName="Helvetica-Bold",
    )

    mono_style = ParagraphStyle(
        "MonoStyle",
        parent=body_style,
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0f172a"),
    )

    elements = []

    risk = data.get("risk", {})
    score = risk.get("score", 0.0)
    classification = str(risk.get("classification", "Informational")).upper()

    # ==========================================
    # SECTION 1: COVER PAGE
    # ==========================================
    elements.append(Spacer(1, 1.2 * inch))
    elements.append(Paragraph("SOC PCAP FORENSIC INVESTIGATION REPORT", title_style))
    elements.append(HRFlowable(width="100%", thickness=3, color=colors.HexColor("#0f172a"), spaceAfter=15))
    elements.append(Paragraph("Automated Network Evidence Capture & Threat Intelligence Correlation", styles["Normal"]))
    elements.append(Spacer(1, 1.5 * inch))

    cover_meta_data = [
        [Paragraph("<b>Report Title:</b>", body_bold), Paragraph(data.get("title", "SOC Investigation"), body_style)],
        [Paragraph("<b>Analyst Username:</b>", body_bold), Paragraph(str(data.get('owner_username', 'System')), body_style)],
        [Paragraph("<b>Investigation ID:</b>", body_bold), Paragraph(str(analysis_id), mono_style)],
        [Paragraph("<b>Analysis Date:</b>", body_bold), Paragraph(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), body_style)],
        [Paragraph("<b>Overall Risk Score:</b>", body_bold), Paragraph(f"<b>{score:.0f} / 100</b> ({classification})", body_bold)],
        [Paragraph("<b>Target File:</b>", body_bold), Paragraph(data.get("filename", "N/A"), body_style)],
        [Paragraph("<b>SHA-256 Hash:</b>", body_bold), Paragraph(data.get("pcap_hash_sha256", "N/A"), mono_style)],
        [Paragraph("<b>File Size:</b>", body_bold), Paragraph(format_bytes(data.get("file_size")), body_style)],
        [Paragraph("<b>Report Version:</b>", body_bold), Paragraph("v1.0.0 (SOC Production Grade)", body_style)],
    ]
    cover_table = Table(cover_meta_data, colWidths=[2.0 * inch, 4.5 * inch])
    cover_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    elements.append(cover_table)
    elements.append(PageBreak())

    # ==========================================
    # SECTION 2: EXECUTIVE SUMMARY & AI SYNTHESIS
    # ==========================================
    elements.append(Paragraph("2. Executive Summary & Analyst Assessment", section_style))
    
    inc_count = len(data.get("incidents", []))
    ref_findings = data.get("relational_findings", [])
    
    crit_count = sum(1 for f in ref_findings if f.get("severity", "").upper() == "CRITICAL")
    high_count = sum(1 for f in ref_findings if f.get("severity", "").upper() == "HIGH")
    med_count = sum(1 for f in ref_findings if f.get("severity", "").upper() == "MEDIUM")
    low_count = sum(1 for f in ref_findings if f.get("severity", "").upper() == "LOW")

    net = data.get("network", {})
    tot_hosts = net.get("unique_hosts_count", 0)
    ext_hosts = net.get("external_hosts_count", 0)

    exec_summary_text = data.get("executive_summary", "No automated summary available.")

    summary_data = [
        [Paragraph("<b>Risk Score:</b>", body_bold), Paragraph(f"<b>{score:.0f} / 100</b> ({classification})", body_bold),
         Paragraph("<b>Incident Count:</b>", body_bold), Paragraph(str(inc_count), body_style)],
        [Paragraph("<b>Critical Findings:</b>", body_bold), Paragraph(str(crit_count), body_style),
         Paragraph("<b>High Findings:</b>", body_bold), Paragraph(str(high_count), body_style)],
        [Paragraph("<b>Medium Findings:</b>", body_bold), Paragraph(str(med_count), body_style),
         Paragraph("<b>Low Findings:</b>", body_bold), Paragraph(str(low_count), body_style)],
        [Paragraph("<b>Total Hosts Observed:</b>", body_bold), Paragraph(str(tot_hosts), body_style),
         Paragraph("<b>External Targets:</b>", body_bold), Paragraph(str(ext_hosts), body_style)],
    ]
    summary_table = Table(summary_data, colWidths=[1.6 * inch, 1.65 * inch, 1.6 * inch, 1.65 * inch])
    summary_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 8))
    
    elements.append(Paragraph("<b>Management Executive Summary:</b>", body_bold))
    elements.append(Paragraph(exec_summary_text, body_style))
    elements.append(Spacer(1, 10))

    # ==========================================
    # SECTION 3: PCAP METADATA
    # ==========================================
    elements.append(Paragraph("3. PCAP Capture Metadata", section_style))
    dur_sec = net.get('duration_seconds', 0.0)
    dur_str = format_duration(dur_sec)

    metadata_rows = [
        [Paragraph("<b>Forensic Property</b>", body_bold), Paragraph("<b>Observed PCAP Fact Value</b>", body_bold)],
        [Paragraph("Filename", body_style), Paragraph(data.get("filename", "N/A"), body_style)],
        [Paragraph("File Size", body_style), Paragraph(format_bytes(data.get("file_size")), body_style)],
        [Paragraph("SHA-256 Hash", body_style), Paragraph(data.get("pcap_hash_sha256", "N/A"), mono_style)],
        [Paragraph("Capture Duration", body_style), Paragraph(dur_str, body_bold)],
        [Paragraph("Packet Count", body_style), Paragraph(f"{data.get('packet_count', 0):,}", body_style)],
        [Paragraph("Link Layer Type", body_style), Paragraph(data.get("link_layer_type", "Ethernet"), body_style)],
        [Paragraph("Snap Length (Max Packet Size)", body_style), Paragraph(f"{data.get('snap_length', 65535)} bytes", body_style)],
        [Paragraph("Capture Start Boundary", body_style), Paragraph(str(data.get("capture_start", "N/A")), mono_style)],
        [Paragraph("Capture End Boundary", body_style), Paragraph(str(data.get("capture_end", "N/A")), mono_style)],
    ]
    meta_table = Table(metadata_rows, colWidths=[2.2 * inch, 4.3 * inch])
    meta_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 10))

    # ==========================================
    # SECTION 4: VISIBILITY AND LIMITATIONS
    # ==========================================
    elements.append(Paragraph("4. Visibility & Analysis Limitations", section_style))
    limits = data.get("visibility_limitations", {}) or {}
    
    vis_protos = []
    if data.get("dns", {}).get("total_queries", 0) > 0: vis_protos.append("DNS")
    if data.get("http", {}).get("total_requests", 0) > 0: vis_protos.append("HTTP")
    if data.get("tls", {}).get("total_sni", 0) > 0: vis_protos.append("TLS")
    if data.get("ftp", {}).get("total_events", 0) > 0: vis_protos.append("FTP")
    if data.get("smtp", {}): vis_protos.append("SMTP")
    if not vis_protos: vis_protos.append("None Identified")

    limits_rows = [
        [Paragraph("<b>Visibility Parameter</b>", body_bold), Paragraph("<b>Status / Disclosure Details</b>", body_bold)],
        [Paragraph("Visible Dissected Protocols", body_style), Paragraph(", ".join(vis_protos), body_style)],
        [Paragraph("Encrypted Traffic Segments", body_style), Paragraph("TLS Payload Encrypted (ALPN, SNI, Client Handshake Visible; Payload body is encrypted); SSH Session Content encrypted.", body_style)],
        [Paragraph("Packet Truncations Flagged", body_style), Paragraph("Yes (Anomalous payload truncations detected)" if limits.get("packet_truncations_observed") else "No truncation anomalies observed", body_style)],
        [Paragraph("Unsupported Protocols Dissected", body_style), Paragraph("QUIC, WireGuard UDP (Bypassed payload parsing)", body_style)],
        [Paragraph("Missing Telemetry Disclosure", body_style), Paragraph("No host process execution context or host file logs mapped (analysis restricted strictly to PCAP content)", body_style)],
        [Paragraph("Analysis Limitations Statement", body_style), Paragraph("Analyses are performed on isolated layer 3/4 network captures. Attributions are based on deterministic protocol parsing and threat intelligence feeds. Detections identify malicious attempts or triggers but do not guarantee success on target servers.", body_style)],
    ]
    limits_table = Table(limits_rows, colWidths=[2.2 * inch, 4.3 * inch])
    limits_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(limits_table)
    elements.append(PageBreak())

    # ==========================================
    # SECTION 5: RISK OVERVIEW
    # ==========================================
    elements.append(Paragraph("5. Risk Assessment Overview", section_style))
    factors = risk.get("breakdown", {}).get("factors", []) or []
    if not factors:
        factors = data.get("risk_breakdown", {}).get("factors", []) or []
        
    factors_rows = [
        [Paragraph("<b>Category Metric</b>", body_bold), Paragraph("<b>Impact Score</b>", body_bold), Paragraph("<b>Contributing Threat Factors / Detail</b>", body_bold)],
    ]
    for fact in factors[:8]:
        factors_rows.append([
            Paragraph(str(fact.get("factor", "General")), body_style),
            Paragraph(f"+{fact.get('points', 0.0):.0f} pts", body_bold),
            Paragraph(str(fact.get("detail", "")), body_style),
        ])
    if len(factors_rows) == 1:
        factors_rows.append([Paragraph("No risk factors flagged", body_style), Paragraph("0 pts", body_style), Paragraph("Traffic evaluated as clean / low-risk.", body_style)])
        
    factors_table = Table(factors_rows, colWidths=[1.8 * inch, 1.2 * inch, 3.5 * inch])
    factors_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(factors_table)
    elements.append(Spacer(1, 10))

    # ==========================================
    # SECTION 6: FINDINGS
    # ==========================================
    elements.append(Paragraph("6. Detailed Forensic Detections & Evidence", section_style))
    if not ref_findings:
        elements.append(Paragraph("No individual threat findings generated.", body_style))
    else:
        for idx, f in enumerate(ref_findings[:10], 1):
            title = f.get("title", f.get("finding", "Anomaly Finding"))
            sev = str(f.get("severity", "MEDIUM")).upper()
            conf = f.get("confidence", "Medium Confidence")
            conf_score = f.get("confidence_score", 80)
            
            elements.append(Paragraph(f"<b>Finding #{idx}: {title}</b>", body_bold))
            
            find_meta = [
                [Paragraph("<b>Severity:</b>", body_bold), Paragraph(sev, body_style),
                 Paragraph("<b>Confidence:</b>", body_bold), Paragraph(f"{conf} ({conf_score}%)", body_style)],
                [Paragraph("<b>Rule ID:</b>", body_bold), Paragraph(str(f.get("rule_id", "N/A")), mono_style),
                 Paragraph("<b>Rule Version:</b>", body_bold), Paragraph(f"v{f.get('rule_version', '1.0')}", body_style)],
                [Paragraph("<b>Detection Type:</b>", body_bold), Paragraph(str(f.get("detection_type", "HEURISTIC")), body_style),
                 Paragraph("<b>MITRE ATT&CK:</b>", body_bold), Paragraph(str(f.get("mitre_technique_id", "N/A")), mono_style)],
                [Paragraph("<b>Source IP:</b>", body_bold), Paragraph(str(f.get("source_ip", "N/A")), mono_style),
                 Paragraph("<b>Destination:</b>", body_bold), Paragraph(f"{f.get('destination_ip', 'N/A')}:{f.get('destination_port', '')}", mono_style)],
            ]
            find_meta_table = Table(find_meta, colWidths=[1.3 * inch, 1.95 * inch, 1.3 * inch, 1.95 * inch])
            find_meta_table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ("PADDING", (0, 0), (-1, -1), 3),
            ]))
            elements.append(find_meta_table)
            elements.append(Spacer(1, 4))
            elements.append(Paragraph(f"<b>Analyst Explanation:</b> {f.get('analyst_explanation')}", body_style))
            elements.append(Paragraph(f"<b>Recommendation:</b> {f.get('recommended_action', 'Investigate endpoint logs.')}", body_style))
            elements.append(Paragraph(f"<b>Detection Scope & Limitations:</b> {f.get('limitations', 'N/A')}", body_style))
            
            packet_evs = f.get("packet_evidence", [])
            if packet_evs:
                elements.append(Paragraph("<b>Dissected Packet Evidence List:</b>", body_bold))
                for pkt in packet_evs[:3]:
                    ev_txt = f" - Packet #{pkt.get('packet_number')} ({pkt.get('protocol')}) at timestamp {pkt.get('timestamp')}: {pkt.get('normalized_value')}"
                    elements.append(Paragraph(ev_txt, mono_style))
            elements.append(Spacer(1, 6))
            elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#cbd5e1"), spaceAfter=6))
    elements.append(PageBreak())

    # ==========================================
    # SECTION 7: IOC SUMMARY
    # ==========================================
    elements.append(Paragraph("7. Indicators of Compromise Summary", section_style))
    ioc_items = data.get("iocs", {}).get("items", [])
    ips = [i for i in ioc_items if i.get("type") in ("ipv4", "ipv6", "IP", "IPv4")]
    domains = [i for i in ioc_items if i.get("type") in ("domain", "Domain")]
    urls = [i for i in ioc_items if i.get("type") in ("url", "URL")]
    
    if ips:
        elements.append(Paragraph("<b>IP Addresses:</b>", body_bold))
        ips_rows = [[Paragraph("<b>IP Address</b>", body_bold), Paragraph("<b>Occurrences</b>", body_bold), Paragraph("<b>Reputation</b>", body_bold)]]
        for ip in ips[:10]:
            ips_rows.append([Paragraph(str(ip.get("value") or ""), mono_style), Paragraph(str(ip.get("occurrences") or "0"), body_style), Paragraph(ip.get("reputation", "Unknown"), body_style)])
        t_ips = Table(ips_rows, colWidths=[3.5 * inch, 1.5 * inch, 1.5 * inch])
        t_ips.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")), ("PADDING", (0, 0), (-1, -1), 3)]))
        elements.append(t_ips)
        elements.append(Spacer(1, 6))
        
    if domains:
        elements.append(Paragraph("<b>Domains:</b>", body_bold))
        dom_rows = [[Paragraph("<b>Domain Hostname</b>", body_bold), Paragraph("<b>Occurrences</b>", body_bold), Paragraph("<b>Reputation</b>", body_bold)]]
        for dom in domains[:10]:
            dom_rows.append([Paragraph(str(dom.get("value") or ""), mono_style), Paragraph(str(dom.get("occurrences") or "0"), body_style), Paragraph(dom.get("reputation", "Unknown"), body_style)])
        t_doms = Table(dom_rows, colWidths=[3.5 * inch, 1.5 * inch, 1.5 * inch])
        t_doms.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")), ("PADDING", (0, 0), (-1, -1), 3)]))
        elements.append(t_doms)
        elements.append(Spacer(1, 6))

    if urls:
        elements.append(Paragraph("<b>URLs:</b>", body_bold))
        url_rows = [[Paragraph("<b>URL String</b>", body_bold), Paragraph("<b>Reputation</b>", body_bold)]]
        for u in urls[:10]:
            url_rows.append([Paragraph(str(u.get("value") or "")[:80], mono_style), Paragraph(u.get("reputation", "Unknown"), body_style)])
        t_urls = Table(url_rows, colWidths=[5.0 * inch, 1.5 * inch])
        t_urls.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")), ("PADDING", (0, 0), (-1, -1), 3)]))
        elements.append(t_urls)
        elements.append(Spacer(1, 6))

    # ==========================================
    # SECTION 8: TIMELINE
    # ==========================================
    elements.append(Paragraph("8. Chronological Network Timeline", section_style))
    timeline = data.get("timeline", [])
    
    timeline_rows = [
        [Paragraph("<b>Time (UTC)</b>", body_bold), Paragraph("<b>Event Type</b>", body_bold), Paragraph("<b>Source IP</b>", body_bold), Paragraph("<b>Duration</b>", body_bold), Paragraph("<b>Narrative Summary</b>", body_bold)]
    ]
    for ev in timeline[:15]:
        susp = ev.get("is_suspicious", False)
        bg_mark = " <font color='#dc2626'>[SUSPICIOUS]</font>" if susp else ""
        c_dur = format_duration(ev.get("duration_seconds", 0))
        timeline_rows.append([
            Paragraph(str(ev.get("timestamp") or "")[:19], mono_style),
            Paragraph(str(ev.get("type", ev.get("event_type", "EVENT"))), body_style),
            Paragraph(str(ev.get("src_ip", ev.get("source_ip", "N/A"))), mono_style),
            Paragraph(c_dur, body_style),
            Paragraph(str(ev.get("summary", "")) + bg_mark, body_style),
        ])
    if len(timeline_rows) == 1:
        timeline_rows.append([Paragraph("No timeline events mapped.", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style)])
        
    timeline_table = Table(timeline_rows, colWidths=[1.3 * inch, 1.0 * inch, 1.1 * inch, 1.4 * inch, 1.7 * inch])
    timeline_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(timeline_table)
    elements.append(PageBreak())

    # ==========================================
    # SECTION 9: TOP CONVERSATIONS WITH DURATIONS
    # ==========================================
    elements.append(Paragraph("9. Top Network Conversations & Durations", section_style))
    conns = net.get("connections", [])
    
    conn_rows = [
        [Paragraph("<b>Source</b>", body_bold), Paragraph("<b>Destination</b>", body_bold), Paragraph("<b>Proto</b>", body_bold), Paragraph("<b>Packets</b>", body_bold), Paragraph("<b>Bytes</b>", body_bold), Paragraph("<b>Duration</b>", body_bold)]
    ]
    for c in conns[:12]:
        c_dur_sec = c.get("duration_seconds", 0.0)
        c_dur_formatted = format_duration(c_dur_sec)
        conn_rows.append([
            Paragraph(f"{c.get('source_ip') or 'N/A'}:{c.get('source_port') or '?'}", mono_style),
            Paragraph(f"{c.get('destination_ip') or 'N/A'}:{c.get('destination_port') or '?'}", mono_style),
            Paragraph(str(c.get("protocol") or "N/A"), body_style),
            Paragraph(str(c.get("packets", 1)), body_style),
            Paragraph(format_bytes(c.get("bytes") or 0), body_style),
            Paragraph(c_dur_formatted, body_style),
        ])
    if len(conn_rows) == 1:
        conn_rows.append([Paragraph("No conversation flows recorded.", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style)])
        
    conn_table = Table(conn_rows, colWidths=[1.2 * inch, 1.2 * inch, 0.6 * inch, 0.7 * inch, 0.8 * inch, 2.0 * inch])
    conn_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(conn_table)
    elements.append(Spacer(1, 10))

    # ==========================================
    # SECTION 10: MITRE ATT&CK MAPPING
    # ==========================================
    elements.append(Paragraph("10. MITRE ATT&CK Mapping Matrix", section_style))
    mitre_list = data.get("mitre_attack", [])
    
    mitre_rows = [
        [Paragraph("<b>Technique ID</b>", body_bold), Paragraph("<b>Technique Name</b>", body_bold), Paragraph("<b>Tactic</b>", body_bold), Paragraph("<b>Confidence</b>", body_bold), Paragraph("<b>Supporting Evidence</b>", body_bold)]
    ]
    for m in mitre_list[:12]:
        mitre_rows.append([
            Paragraph(str(m.get("technique_id") or "N/A"), mono_style),
            Paragraph(str(m.get("technique_name") or "Unknown Technique"), body_style),
            Paragraph(str(m.get("tactic") or "N/A"), body_style),
            Paragraph(m.get("confidence", "Medium"), body_style),
            Paragraph(str(m.get("finding_title") or m.get("description") or "N/A"), body_style),
        ])
    if len(mitre_rows) == 1:
        mitre_rows.append([Paragraph("No MITRE ATT&CK techniques mapped.", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style), Paragraph("N/A", body_style)])
        
    mitre_table = Table(mitre_rows, colWidths=[1.1 * inch, 1.4 * inch, 1.2 * inch, 1.1 * inch, 1.7 * inch])
    mitre_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f8fafc")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(mitre_table)
    elements.append(Spacer(1, 10))

    # ==========================================
    # SECTION 11: REMEDIATION PLAYBOOK
    # ==========================================
    elements.append(Paragraph("11. Incident Response Remediation Guidance", section_style))
    recs_rows = [
        [Paragraph("<b>Playbook Phase</b>", body_bold), Paragraph("<b>Remediation Actions Required</b>", body_bold)],
        [Paragraph("Containment Actions", body_style), Paragraph("1. Segment and isolate hosts displaying C2 beaconing or tunneling anomalies from the local VLAN immediately.\n2. Revoke active user session tokens used by affected hosts during authentication events.", body_style)],
        [Paragraph("Investigation Actions", body_style), Paragraph("1. Run endpoint process tree audits on local machines to find processes binding network ports.\n2. Retrieve event logger dumps for OS utilities certutil/powershell execution commands.", body_style)],
        [Paragraph("Monitoring Actions", body_style), Paragraph("1. Configure SIEM firewall logs alerting on outbound connections to suspicious destination IPs.\n2. Track DNS query volume to identify new subdomains resolution spikes.", body_style)],
    ]
    recs_table = Table(recs_rows, colWidths=[1.8 * inch, 4.7 * inch])
    recs_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(recs_table)

    doc.build(elements, canvasmaker=NumberedCanvas)

    if filepath != internal_filepath:
        import shutil
        shutil.copy2(filepath, internal_filepath)

    logger.info("Professional SOC Investigation PDF report generated: %s", filepath)
    return filepath
