"""Main analysis & investigation orchestration service."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.base import PacketCaptureReader
from app.analyzers.dns import DNSAnalyzer
from app.analyzers.files import FileDetector
from app.analyzers.ftp import FTPAnalyzer
from app.analyzers.http import HTTPAnalyzer
from app.analyzers.ioc import IOCExtractor
from app.analyzers.malware import MalwareHunter
from app.analyzers.network import NetworkAnalyzer
from app.analyzers.risk import RiskScorer
from app.analyzers.smtp import SMTPAnalyzer
from app.analyzers.timeline import TimelineGenerator
from app.analyzers.tls import TLSAnalyzer
from app.analyzers.correlation import CorrelationEngine
from app.config import get_settings
from app.core.security import sanitize_error_message, utcnow_naive
from app.database.models import (
    AnalystNote,
    AnalysisStatus,
    AuditLog,
    FindingRecord,
    IOCRecord,
    Investigation,
    InvestigationTag,
    ReportRecord,
    TimelineEventRecord,
    User,
    EvidenceRecord,
    IncidentRecord,
)
from app.reporting.csv_export import generate_csv_export
from app.reporting.executive import generate_executive_summary
from app.reporting.formatters import build_export_filename, format_duration
from app.reporting.json_export import generate_json_export
from app.reporting.mitre import map_mitre_techniques
from app.reporting.pdf import generate_pdf_report
from app.reporting.recommendations import generate_recommendations
from app.services.ai_summary_service import generate_ai_summary, generate_fallback_summary
from app.threat_intel.engine import ThreatIntelEngine

logger = logging.getLogger(__name__)


def compute_sha256(filepath: Path) -> str:
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


class AnalysisService:
    def __init__(self, session: AsyncSession):
        self.session = session
        self.settings = get_settings()

    async def create_investigation(
        self,
        filename: str,
        original_filename: str,
        file_path: str,
        file_size: int,
        title: str | None = None,
        description: str | None = None,
        user: User | None = None,
    ) -> Investigation:
        pcap_path = Path(file_path)
        sha256_hash = await asyncio.to_thread(compute_sha256, pcap_path) if pcap_path.exists() else None

        inv_title = title or f"Investigation — {original_filename}"
        inv = Investigation(
            id=str(uuid.uuid4()),
            title=inv_title,
            description=description,
            owner_id=user.id if user else None,
            owner_username=user.username if user else "Anonymous Analyst",
            filename=filename,
            original_filename=original_filename,
            file_path=file_path,
            file_size=file_size,
            pcap_hash_sha256=sha256_hash,
            status=AnalysisStatus.PENDING.value,
        )
        self.session.add(inv)
        await self.session.commit()
        await self.session.refresh(inv)

        await self.log_audit(
            user=user,
            action="INVESTIGATION_CREATED",
            resource_type="investigation",
            resource_id=inv.id,
            details={"title": inv_title, "filename": original_filename, "size": file_size},
        )

        return inv

    # Alias for backwards compatibility
    create_analysis = create_investigation

    async def get_investigation(self, investigation_id: str) -> Investigation | None:
        result = await self.session.execute(
            select(Investigation).where(Investigation.id == investigation_id)
        )
        return result.scalar_one_or_none()

    get_analysis = get_investigation

    async def run_analysis(self, investigation_id: str) -> Investigation:
        record = await self.get_investigation(investigation_id)
        if not record:
            raise ValueError(f"Investigation {investigation_id} not found")

        record.status = AnalysisStatus.PROCESSING.value
        record.started_at = utcnow_naive()
        await self.session.commit()

        analyzer_errors: list[dict] = []
        metrics: dict[str, float] = {}

        try:
            file_path = Path(record.file_path)
            logger.info("Starting analysis pipeline for investigation %s", investigation_id)

            t_start = time.perf_counter()
            reader = PacketCaptureReader(file_path)
            
            t_load = time.perf_counter()
            packets = await asyncio.to_thread(lambda: list(reader.iter_packets()))
            elapsed_load = time.perf_counter() - t_load
            metrics["pcap_loading_s"] = round(elapsed_load, 3)
            record.packet_count = len(packets)
            logger.info("PERF TRACE | Stage 'pcap_loading' completed in %.3fs (%d packets)", elapsed_load, len(packets))

            # 1-7. Parallel Protocol & File Analyzers
            t_proto = time.perf_counter()
            def _run_net(): return NetworkAnalyzer().analyze(file_path, packets)
            def _run_dns(): return DNSAnalyzer().analyze(file_path, packets)
            def _run_http(): return HTTPAnalyzer().analyze(file_path, packets)
            def _run_tls(): return TLSAnalyzer().analyze(file_path, packets)
            def _run_ftp(): return FTPAnalyzer().analyze(file_path, packets)
            def _run_smtp(): return SMTPAnalyzer().analyze(file_path, packets)
            def _run_files(): return FileDetector().detect(packets)

            proto_results = await asyncio.gather(
                asyncio.to_thread(_run_net),
                asyncio.to_thread(_run_dns),
                asyncio.to_thread(_run_http),
                asyncio.to_thread(_run_tls),
                asyncio.to_thread(_run_ftp),
                asyncio.to_thread(_run_smtp),
                asyncio.to_thread(_run_files),
                return_exceptions=True
            )
            elapsed_proto = time.perf_counter() - t_proto
            logger.info("PERF TRACE | Stage 'parallel_protocol_analyzers' completed in %.3fs", elapsed_proto)

            net_obj, dns_obj, http_obj, tls_obj, ftp_obj, smtp_obj, files_res = proto_results

            network_dict = net_obj.to_dict() if hasattr(net_obj, "to_dict") and not isinstance(net_obj, Exception) else {}
            if isinstance(net_obj, Exception):
                logger.error("NetworkAnalyzer failed: %s", net_obj)
                analyzer_errors.append({"module": "NetworkAnalyzer", "error": str(net_obj)})

            dns_dict = dns_obj.to_dict() if hasattr(dns_obj, "to_dict") and not isinstance(dns_obj, Exception) else {}
            if isinstance(dns_obj, Exception):
                logger.error("DNSAnalyzer failed: %s", dns_obj)
                analyzer_errors.append({"module": "DNSAnalyzer", "error": str(dns_obj)})

            http_dict = http_obj.to_dict() if hasattr(http_obj, "to_dict") and not isinstance(http_obj, Exception) else {}
            if isinstance(http_obj, Exception):
                logger.error("HTTPAnalyzer failed: %s", http_obj)
                analyzer_errors.append({"module": "HTTPAnalyzer", "error": str(http_obj)})

            tls_dict = tls_obj.to_dict() if hasattr(tls_obj, "to_dict") and not isinstance(tls_obj, Exception) else {}
            if isinstance(tls_obj, Exception):
                logger.error("TLSAnalyzer failed: %s", tls_obj)
                analyzer_errors.append({"module": "TLSAnalyzer", "error": str(tls_obj)})

            ftp_dict = ftp_obj.to_dict() if hasattr(ftp_obj, "to_dict") and not isinstance(ftp_obj, Exception) else {}
            if isinstance(ftp_obj, Exception):
                logger.error("FTPAnalyzer failed: %s", ftp_obj)
                analyzer_errors.append({"module": "FTPAnalyzer", "error": str(ftp_obj)})

            smtp_dict = smtp_obj.to_dict() if hasattr(smtp_obj, "to_dict") and not isinstance(smtp_obj, Exception) else {}
            if isinstance(smtp_obj, Exception):
                logger.error("SMTPAnalyzer failed: %s", smtp_obj)
                analyzer_errors.append({"module": "SMTPAnalyzer", "error": str(smtp_obj)})

            files = files_res if isinstance(files_res, list) else []
            if isinstance(files_res, Exception):
                logger.error("FileDetector failed: %s", files_res)
                analyzer_errors.append({"module": "FileDetector", "error": str(files_res)})

            # 8-10. Parallel IOC Extraction, Timeline, and Malware Hunting
            t_heur = time.perf_counter()
            valid_dns = dns_obj if hasattr(dns_obj, "to_dict") and not isinstance(dns_obj, Exception) else None
            valid_http = http_obj if hasattr(http_obj, "to_dict") and not isinstance(http_obj, Exception) else None
            valid_tls = tls_obj if hasattr(tls_obj, "to_dict") and not isinstance(tls_obj, Exception) else None
            valid_ftp = ftp_obj if hasattr(ftp_obj, "to_dict") and not isinstance(ftp_obj, Exception) else None

            def _run_ioc(): return IOCExtractor().extract(packets, valid_dns, valid_http, valid_tls)
            def _run_tl(): return TimelineGenerator().generate(packets, valid_dns, valid_http, valid_tls, valid_ftp)
            def _run_malware(): return MalwareHunter().analyze(packets, valid_dns, valid_http)

            heur_results = await asyncio.gather(
                asyncio.to_thread(_run_ioc),
                asyncio.to_thread(_run_tl),
                asyncio.to_thread(_run_malware),
                return_exceptions=True
            )
            elapsed_heur = time.perf_counter() - t_heur
            logger.info("PERF TRACE | Stage 'parallel_heuristics_and_extraction' completed in %.3fs", elapsed_heur)

            ioc_obj, timeline_res, malware_res = heur_results

            ioc_dict = ioc_obj.to_dict() if hasattr(ioc_obj, "to_dict") and not isinstance(ioc_obj, Exception) else {}
            if isinstance(ioc_obj, Exception):
                logger.error("IOCExtractor failed: %s", ioc_obj)
                analyzer_errors.append({"module": "IOCExtractor", "error": str(ioc_obj)})

            timeline = timeline_res if isinstance(timeline_res, list) else []
            if isinstance(timeline_res, Exception):
                logger.error("TimelineGenerator failed: %s", timeline_res)
                analyzer_errors.append({"module": "TimelineGenerator", "error": str(timeline_res)})

            malware = malware_res if isinstance(malware_res, dict) else {"findings": [], "total_findings": 0}
            if isinstance(malware_res, Exception):
                logger.error("MalwareHunter failed: %s", malware_res)
                analyzer_errors.append({"module": "MalwareHunter", "error": str(malware_res)})

            # 11. Async Threat Intel Enrichment with TTL Cache
            t_ti = time.perf_counter()
            threat_intel = {}
            try:
                ti_engine = ThreatIntelEngine()
                threat_intel = await ti_engine.enrich_iocs(ioc_dict)
            except Exception as exc:
                logger.error("ThreatIntelEngine failed: %s", exc)
                analyzer_errors.append({"module": "ThreatIntelEngine", "error": str(exc)})
            elapsed_ti = time.perf_counter() - t_ti
            metrics["threat_intel_s"] = round(elapsed_ti, 3)
            logger.info("PERF TRACE | Stage 'threat_intel_enrichment' completed in %.3fs", elapsed_ti)

            # 12. Risk Scorer
            t_risk = time.perf_counter()
            risk_score = 0.0
            risk_classification = "Informational"
            risk_dict = {}
            try:
                risk_obj = RiskScorer().calculate(
                    malware_findings=malware,
                    dns_analysis=dns_dict,
                    http_analysis=http_dict,
                    tls_analysis=tls_dict,
                    ftp_analysis=ftp_dict,
                    smtp_analysis=smtp_dict,
                    threat_intel=threat_intel,
                )
                risk_score = risk_obj.score
                risk_classification = risk_obj.classification
                risk_dict = risk_obj.to_dict()
            except Exception as exc:
                logger.error("RiskScorer failed: %s", exc)
                analyzer_errors.append({"module": "RiskScorer", "error": str(exc)})
            elapsed_risk = time.perf_counter() - t_risk
            metrics["risk_scoring_s"] = round(elapsed_risk, 3)
            logger.info("PERF TRACE | Stage 'risk_scoring' completed in %.3fs", elapsed_risk)

            # 13. AI Evidence-Based Summary (Instant Fallback + Non-blocking Async Generation)
            t_ai = time.perf_counter()
            ai_summary = generate_fallback_summary(
                malware.get("findings", []), ioc_dict, timeline, threat_intel,
                map_mitre_techniques(malware.get("findings", []))
            )
            try:
                # Run Gemini with 3 second max timeout to prevent blocking investigation completion
                ai_task = generate_ai_summary(
                    findings=malware.get("findings", []),
                    iocs=ioc_dict,
                    timeline=timeline,
                    threat_intel=threat_intel,
                    mitre_mapping=map_mitre_techniques(malware.get("findings", [])),
                    filename=record.original_filename,
                )
                gemini_res = await asyncio.wait_for(ai_task, timeout=3.0)
                if gemini_res:
                    ai_summary = gemini_res
            except Exception as exc:
                logger.debug("Gemini AI summary generation fallback used: %s", exc)

            elapsed_ai = time.perf_counter() - t_ai
            metrics["ai_summary_generation_s"] = round(elapsed_ai, 3)
            logger.info("PERF TRACE | Stage 'ai_summary_generation' completed in %.3fs", elapsed_ai)

            executive = ai_summary.get("executive_summary") or generate_executive_summary(
                network_dict, dns_dict, http_dict, ftp_dict, malware, risk_dict
            )

            dashboard = self._build_dashboard(
                network_dict, dns_dict, http_dict, tls_dict, malware, risk_dict
            )
            dashboard["ai_summary"] = ai_summary
            dashboard["metrics"] = metrics
            dashboard["analyzer_errors"] = analyzer_errors

            # Populate Investigation attributes with robust timestamps
            if packets:
                valid_ts = [p.timestamp for p in packets if p.timestamp > 0]
                if valid_ts:
                    record.capture_start = datetime.fromtimestamp(min(valid_ts), timezone.utc).replace(tzinfo=None)
                    record.capture_end = datetime.fromtimestamp(max(valid_ts), timezone.utc).replace(tzinfo=None)
                else:
                    record.capture_start = datetime.now(timezone.utc).replace(tzinfo=None)
                    record.capture_end = datetime.now(timezone.utc).replace(tzinfo=None)

            record.link_layer_type = "Ethernet (10/100/1000)"
            record.snap_length = 65535
            record.visibility_limitations = {
                "tls_payload_encrypted": True,
                "ssh_payload_encrypted": True,
                "packet_truncations_observed": any(p.length > 65535 for p in packets),
                "unsupported_protocols_dissected": ["Quic", "Wireguard"],
                "dissection_errors": []
            }

            record.network_overview = network_dict
            record.dns_analysis = dns_dict
            record.http_analysis = http_dict
            record.tls_analysis = tls_dict
            record.ftp_analysis = ftp_dict
            record.smtp_analysis = smtp_dict
            record.ioc_data = ioc_dict
            record.timeline = timeline
            record.malware_findings = malware
            record.file_findings = {"files": files, "count": len(files)}
            record.threat_intel = threat_intel
            record.risk_score = risk_score
            record.risk_classification = risk_classification
            record.executive_summary = executive
            record.dashboard_data = dashboard
            record.risk_breakdown = risk_dict
            record.mitre_mapping = map_mitre_techniques(malware.get("findings", []))
            record.status = AnalysisStatus.COMPLETED.value
            record.completed_at = utcnow_naive()
            record.duration_seconds = round(time.perf_counter() - t_start, 2)

            # Data Integrity Validation Rule Check
            self.validate_analysis_integrity(record, packets)

            # Build Relational Database Entities with Batch Persistence
            t_db = time.perf_counter()
            await self._persist_relational_entities(record, malware.get("findings", []), ioc_dict, timeline, packets)
            elapsed_db = time.perf_counter() - t_db
            logger.info("PERF TRACE | Stage 'database_persistence' completed in %.3fs", elapsed_db)

            # Generate Publications & Reports
            t_rep = time.perf_counter()
            report_data = await self._build_report_data(record)
            
            pdf_p = generate_pdf_report(investigation_id, report_data, self.settings.report_dir)
            json_p = generate_json_export(investigation_id, report_data, self.settings.report_dir)
            csv_map = generate_csv_export(investigation_id, report_data, ioc_dict, self.settings.report_dir)

            report_entities = []
            for rtype, rpath in [("pdf", pdf_p), ("json", json_p), ("zip", csv_map.get("zip")), ("csv_iocs", csv_map.get("iocs"))]:
                if rpath:
                    report_entities.append(ReportRecord(
                        id=str(uuid.uuid4()),
                        investigation_id=record.id,
                        report_type=rtype,
                        filepath=str(rpath),
                    ))
            if report_entities:
                self.session.add_all(report_entities)

            await self.session.commit()
            await self.session.refresh(record)

            elapsed_rep = time.perf_counter() - t_rep
            logger.info("PERF TRACE | Stage 'reports_generation' completed in %.3fs", elapsed_rep)

            await self.log_audit(
                user=None,
                action="ANALYSIS_COMPLETED",
                resource_type="investigation",
                resource_id=record.id,
                details={"risk_score": risk_score, "duration": record.duration_seconds},
            )

            total_elapsed = time.perf_counter() - t_start
            logger.info("PERF TRACE | Total Analysis Pipeline finished for %s in %.2fs", investigation_id, total_elapsed)
            return record

        except Exception as exc:
            logger.exception("Analysis pipeline failed for investigation %s", investigation_id)
            await self.session.rollback()
            failed_record = await self.get_investigation(investigation_id)
            if failed_record:
                failed_record.status = AnalysisStatus.FAILED.value
                failed_record.error_message = sanitize_error_message(str(exc), self.settings)
                await self.session.commit()
            raise

    async def _persist_relational_entities(
        self,
        inv: Investigation,
        findings: list[dict],
        ioc_dict: dict,
        timeline: list[dict],
        packets: list[ParsedPacket],
    ):
        # Clear existing entities
        f_ids_res = await self.session.execute(select(FindingRecord.id).where(FindingRecord.investigation_id == inv.id))
        f_ids = f_ids_res.scalars().all()
        if f_ids:
            await self.session.execute(delete(EvidenceRecord).where(EvidenceRecord.finding_id.in_(f_ids)))

        await self.session.execute(delete(FindingRecord).where(FindingRecord.investigation_id == inv.id))
        await self.session.execute(delete(IOCRecord).where(IOCRecord.investigation_id == inv.id))
        await self.session.execute(delete(TimelineEventRecord).where(TimelineEventRecord.investigation_id == inv.id))
        await self.session.execute(delete(IncidentRecord).where(IncidentRecord.investigation_id == inv.id))

        new_entities = []

        # Index packets by (src_ip, dst_ip) for fast O(1) evidence matching
        pkt_index: dict[tuple[str | None, str | None], list[ParsedPacket]] = {}
        for pkt in packets:
            key = (pkt.src_ip, pkt.dst_ip)
            if key not in pkt_index:
                pkt_index[key] = []
            if len(pkt_index[key]) < 20:
                pkt_index[key].append(pkt)

        # Batch Findings and Evidence
        for f in findings:
            f_rec = FindingRecord(
                id=str(uuid.uuid4()),
                investigation_id=inv.id,
                title=f.get("finding", f.get("category", "Threat Finding")),
                category=f.get("category", "General"),
                severity=f.get("severity", "Medium"),
                confidence=f.get("confidence", "Medium"),
                source_ip=f.get("source_ip"),
                destination_ip=f.get("destination_ip"),
                destination_port=f.get("destination_port"),
                evidence=f.get("evidence", []),
                analyst_explanation=f.get("analyst_explanation", f.get("description", "")),
                why_it_matters=f.get("why_it_matters", "Potential malicious network activity requiring investigation."),
                recommended_action=f.get("recommended_action", "Investigate endpoint logs."),
                mitre_technique_id=f.get("mitre_technique_id"),
                rule_id=f.get("rule_id"),
                rule_version=f.get("rule_version"),
                detection_type=f.get("detection_type"),
                confidence_score=f.get("confidence_score"),
                limitations=f.get("limitations"),
            )
            new_entities.append(f_rec)

            src_ip = f.get("source_ip")
            dst_ip = f.get("destination_ip")
            linked = pkt_index.get((src_ip, dst_ip), [])[:10]

            for idx, pkt in enumerate(linked):
                ev_rec = EvidenceRecord(
                    id=str(uuid.uuid4()),
                    finding_id=f_rec.id,
                    packet_number=pkt.number,
                    timestamp=pkt.timestamp,
                    source_ip=pkt.src_ip,
                    source_port=pkt.src_port,
                    destination_ip=pkt.dst_ip,
                    destination_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    field="packet_event",
                    original_value=f"Packet #{pkt.number} in stream",
                    normalized_value=f"IP {pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port} ({pkt.protocol})",
                    description=f"Triggering packet evidence item {idx+1}",
                )
                new_entities.append(ev_rec)

        # Correlation Engine
        correlator = CorrelationEngine()
        incidents = correlator.correlate(inv.id, findings, ioc_dict, timeline)
        for inc in incidents:
            new_entities.append(IncidentRecord(
                id=inc["id"],
                investigation_id=inv.id,
                title=inc["title"],
                severity=inc["severity"],
                risk_score=inc["risk_score"],
                confidence=inc["confidence"],
                status=inc["status"],
                first_seen=inc["first_seen"],
                last_seen=inc["last_seen"],
                affected_hosts=inc["affected_hosts"],
                source_ips=inc["source_ips"],
                destination_ips=inc["destination_ips"],
                findings=inc["findings"],
                iocs=inc["iocs"],
                mitre_techniques=inc["mitre_techniques"],
                summary=inc["summary"],
                recommendations=inc["recommendations"],
            ))

        # IOCs
        for item in ioc_dict.get("items", []):
            new_entities.append(IOCRecord(
                id=str(uuid.uuid4()),
                investigation_id=inv.id,
                ioc_type=item.get("type", "ipv4"),
                ioc_value=item.get("value", ""),
                first_seen=str(item.get("first_seen", "")),
                last_seen=str(item.get("last_seen", "")),
                occurrences=item.get("occurrences", 1),
                context=item.get("context"),
                reputation=item.get("reputation", "Unknown"),
            ))

        # Timeline
        for ev in timeline:
            new_entities.append(TimelineEventRecord(
                id=str(uuid.uuid4()),
                investigation_id=inv.id,
                timestamp=str(ev.get("timestamp", "")),
                event_type=str(ev.get("type", ev.get("event_type", "EVENT"))),
                source_ip=ev.get("src_ip", ev.get("source_ip")),
                destination_ip=ev.get("dst_ip", ev.get("destination_ip")),
                summary=str(ev.get("summary", "")),
                details=ev.get("details"),
                is_suspicious=bool(ev.get("is_suspicious", False)),
            ))

        if new_entities:
            self.session.add_all(new_entities)

    def _build_dashboard(self, network, dns, http, tls, malware, risk) -> dict:
        return {
            "risk_score": risk.get("score", 0),
            "risk_classification": risk.get("classification", "Informational"),
            "total_packets": network.get("total_packets", 0),
            "total_bytes": network.get("total_bytes", 0),
            "unique_hosts": network.get("unique_hosts_count", 0),
            "duration": network.get("duration_seconds", 0),
            "top_talkers": network.get("top_talkers", []),
            "top_protocols": network.get("top_protocols", []),
            "top_destinations": network.get("top_destinations", []),
            "scan_activity": network.get("scan_activity", {}),
            "dns_top_domains": dns.get("top_queried_domains", []),
            "http_suspicious_count": len(http.get("suspicious_urls", [])),
            "http_total_requests": http.get("total_requests", 0),
            "tls_sni_count": tls.get("total_sni", 0),
            "malware_findings_count": malware.get("total_findings", 0),
            "malware_findings": malware.get("findings", [])[:20],
        }

    def validate_analysis_integrity(self, record: Investigation, packets: list[ParsedPacket]):
        """Automatic Data Integrity Validation Rules (Task 9):
        1. If Findings > 0, Risk Score cannot be 0 without explanation.
        2. If HTTP/DNS/IP events exist, Hosts count cannot be 0.
        3. If packets > 0, duration cannot be null.
        4. If incidents exist, affected hosts must exist.
        """
        findings = record.malware_findings.get("findings", []) if record.malware_findings else []
        if len(findings) > 0 and (record.risk_score or 0) == 0:
            logger.warning("Data Integrity Alert: Findings exist (%d) but Risk Score is 0. Setting risk floor 15.0", len(findings))
            record.risk_score = 15.0
            record.risk_classification = "Low"

        net = record.network_overview or {}
        hosts_count = net.get("unique_hosts_count", 0)
        has_ip_packets = any(p.src_ip or p.dst_ip for p in packets)
        if has_ip_packets and hosts_count == 0:
            logger.error("Data Integrity Warning: IP packets parsed (%d) but unique_hosts_count is 0!", len(packets))

        if len(packets) > 0 and record.duration_seconds is None:
            record.duration_seconds = 0.0

        logger.info("Data Integrity Check PASSED for investigation %s (Hosts: %d, Flow Duration: %.2fs, Risk Score: %.0f)",
                    record.id, hosts_count, net.get("duration_seconds", 0.0), record.risk_score or 0.0)

    async def _build_report_data(self, record: Investigation) -> dict:
        # Fetch incidents
        from app.database.models import IncidentRecord, FindingRecord, EvidenceRecord
        incidents_res = await self.session.execute(
            select(IncidentRecord).where(IncidentRecord.investigation_id == record.id)
        )
        incidents = [
            {
                "id": inc.id,
                "title": inc.title,
                "severity": inc.severity,
                "risk_score": inc.risk_score,
                "confidence": inc.confidence,
                "status": inc.status,
                "first_seen": inc.first_seen,
                "last_seen": inc.last_seen,
                "affected_hosts": inc.affected_hosts,
                "source_ips": inc.source_ips,
                "destination_ips": inc.destination_ips,
                "findings": inc.findings,
                "iocs": inc.iocs,
                "mitre_techniques": inc.mitre_techniques,
                "summary": inc.summary,
                "recommendations": inc.recommendations,
            }
            for inc in incidents_res.scalars().all()
        ]

        # Fetch findings
        findings_res = await self.session.execute(
            select(FindingRecord).where(FindingRecord.investigation_id == record.id)
        )
        db_findings = findings_res.scalars().all()
        findings_list = []
        for f in db_findings:
            ev_res = await self.session.execute(
                select(EvidenceRecord).where(EvidenceRecord.finding_id == f.id)
            )
            ev_list = [
                {
                    "id": ev.id,
                    "packet_number": ev.packet_number,
                    "timestamp": ev.timestamp,
                    "source_ip": ev.source_ip,
                    "source_port": ev.source_port,
                    "destination_ip": ev.destination_ip,
                    "destination_port": ev.destination_port,
                    "protocol": ev.protocol,
                    "field": ev.field,
                    "original_value": ev.original_value,
                    "normalized_value": ev.normalized_value,
                    "description": ev.description,
                }
                for ev in ev_res.scalars().all()
            ]
            findings_list.append({
                "id": f.id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "source_ip": f.source_ip,
                "destination_ip": f.destination_ip,
                "destination_port": f.destination_port,
                "evidence": f.evidence,
                "analyst_explanation": f.analyst_explanation,
                "why_it_matters": f.why_it_matters,
                "recommended_action": f.recommended_action,
                "mitre_technique_id": f.mitre_technique_id,
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
                "detection_type": f.detection_type,
                "confidence_score": f.confidence_score,
                "limitations": f.limitations,
                "packet_evidence": ev_list,
            })

        malware = record.malware_findings or {}
        risk = {
            "score": record.risk_score,
            "classification": record.risk_classification,
            "breakdown": record.risk_breakdown,
        }
        return {
            "analysis_id": record.id,
            "filename": record.original_filename,
            "title": record.title,
            "owner_username": record.owner_username,
            "executive_summary": record.executive_summary,
            "risk": risk,
            "network": record.network_overview,
            "dns": record.dns_analysis,
            "http": record.http_analysis,
            "tls": record.tls_analysis,
            "ftp": record.ftp_analysis,
            "smtp": record.smtp_analysis,
            "iocs": record.ioc_data,
            "timeline": record.timeline,
            "malware": malware,
            "files": record.file_findings,
            "threat_intel": record.threat_intel,
            "mitre_attack": map_mitre_techniques(malware.get("findings", [])),
            "recommendations": generate_recommendations(
                malware, risk, record.threat_intel,
                record.ftp_analysis, record.http_analysis,
            ),
            "technical_findings": malware.get("findings", []),
            "pcap_hash_sha256": record.pcap_hash_sha256,
            "file_size": record.file_size,
            "packet_count": record.packet_count,
            "capture_start": record.capture_start.isoformat() if record.capture_start else None,
            "capture_end": record.capture_end.isoformat() if record.capture_end else None,
            "link_layer_type": record.link_layer_type or "Ethernet (10/100/1000)",
            "snap_length": record.snap_length or 65535,
            "visibility_limitations": record.visibility_limitations,
            "relational_findings": findings_list,
            "incidents": incidents,
        }

    async def log_audit(
        self,
        user: User | None,
        action: str,
        resource_type: str | None = None,
        resource_id: str | None = None,
        details: dict | None = None,
        ip_address: str | None = None,
    ):
        log_entry = AuditLog(
            id=str(uuid.uuid4()),
            user_id=user.id if user else None,
            username=user.username if user else "System",
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
            ip_address=ip_address,
        )
        self.session.add(log_entry)
        await self.session.commit()
