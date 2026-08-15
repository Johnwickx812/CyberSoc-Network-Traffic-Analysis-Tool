"""Main analysis orchestration service."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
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
from app.config import get_settings
from app.database.models import AnalysisRecord, AnalysisStatus
from app.reporting.executive import generate_executive_summary
from app.reporting.pdf import generate_csv_report, generate_json_report, generate_pdf_report
from app.threat_intel.engine import ThreatIntelEngine

logger = logging.getLogger(__name__)


class AnalysisService:
    def __init__(self, session: AsyncSession):
        self.session = session
        self.settings = get_settings()

    async def create_analysis(self, filename: str, original_filename: str, file_path: str, file_size: int) -> AnalysisRecord:
        record = AnalysisRecord(
            id=str(uuid.uuid4()),
            filename=filename,
            original_filename=original_filename,
            file_path=file_path,
            file_size=file_size,
            status=AnalysisStatus.PENDING.value,
        )
        self.session.add(record)
        await self.session.commit()
        await self.session.refresh(record)
        return record

    async def get_analysis(self, analysis_id: str) -> AnalysisRecord | None:
        result = await self.session.execute(
            select(AnalysisRecord).where(AnalysisRecord.id == analysis_id)
        )
        return result.scalar_one_or_none()

    async def run_analysis(self, analysis_id: str) -> AnalysisRecord:
        record = await self.get_analysis(analysis_id)
        if not record:
            raise ValueError(f"Analysis {analysis_id} not found")

        record.status = AnalysisStatus.PROCESSING.value
        await self.session.commit()

        try:
            file_path = Path(record.file_path)
            logger.info("Starting analysis for %s", analysis_id)

            reader = PacketCaptureReader(file_path)
            packets = list(reader.iter_packets())
            logger.info("Loaded %d packets", len(packets))

            network = NetworkAnalyzer().analyze(file_path, packets)
            dns = DNSAnalyzer().analyze(file_path, packets)
            http = HTTPAnalyzer().analyze(file_path, packets)
            tls = TLSAnalyzer().analyze(file_path, packets)
            ftp = FTPAnalyzer().analyze(file_path, packets)
            smtp = SMTPAnalyzer().analyze(file_path, packets)
            iocs = IOCExtractor().extract(packets, dns, http, tls)
            timeline = TimelineGenerator().generate(packets, dns, http, tls, ftp)
            malware = MalwareHunter().analyze(packets, dns, http)
            files = FileDetector().detect(packets)

            ti_engine = ThreatIntelEngine()
            threat_intel = await ti_engine.enrich_iocs(iocs.to_dict())

            risk = RiskScorer().calculate(
                malware_findings=malware,
                dns_analysis=dns.to_dict(),
                http_analysis=http.to_dict(),
                tls_analysis=tls.to_dict(),
                ftp_analysis=ftp.to_dict(),
                smtp_analysis=smtp.to_dict(),
                threat_intel=threat_intel,
            )

            executive = generate_executive_summary(
                network.to_dict(), dns.to_dict(), http.to_dict(),
                ftp.to_dict(), malware, risk.to_dict(),
            )

            dashboard = self._build_dashboard(
                network.to_dict(), dns.to_dict(), http.to_dict(),
                tls.to_dict(), malware, risk.to_dict(),
            )

            record.network_overview = network.to_dict()
            record.dns_analysis = dns.to_dict()
            record.http_analysis = http.to_dict()
            record.tls_analysis = tls.to_dict()
            record.ftp_analysis = ftp.to_dict()
            record.smtp_analysis = smtp.to_dict()
            record.ioc_data = iocs.to_dict()
            record.timeline = timeline
            record.malware_findings = malware
            record.file_findings = {"files": files, "count": len(files)}
            record.threat_intel = threat_intel
            record.risk_score = risk.score
            record.risk_classification = risk.classification
            record.executive_summary = executive
            record.dashboard_data = dashboard
            record.status = AnalysisStatus.COMPLETED.value
            record.completed_at = datetime.utcnow()

            report_data = self._build_report_data(record)
            generate_pdf_report(analysis_id, report_data, self.settings.report_dir)
            generate_json_report(analysis_id, report_data, self.settings.report_dir)
            generate_csv_report(analysis_id, iocs.to_dict(), self.settings.report_dir)

            await self.session.commit()
            await self.session.refresh(record)
            logger.info("Analysis completed for %s", analysis_id)
            return record

        except Exception as exc:
            logger.exception("Analysis failed for %s", analysis_id)
            record.status = AnalysisStatus.FAILED.value
            record.error_message = str(exc)
            await self.session.commit()
            raise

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
            "dns_top_domains": dns.get("top_queried_domains", []),
            "http_suspicious_count": len(http.get("suspicious_urls", [])),
            "http_total_requests": http.get("total_requests", 0),
            "tls_sni_count": tls.get("total_sni", 0),
            "malware_findings_count": malware.get("total_findings", 0),
            "malware_findings": malware.get("findings", [])[:20],
        }

    def _build_report_data(self, record: AnalysisRecord) -> dict:
        return {
            "analysis_id": record.id,
            "filename": record.original_filename,
            "executive_summary": record.executive_summary,
            "risk": {
                "score": record.risk_score,
                "classification": record.risk_classification,
            },
            "network": record.network_overview,
            "dns": record.dns_analysis,
            "http": record.http_analysis,
            "tls": record.tls_analysis,
            "ftp": record.ftp_analysis,
            "smtp": record.smtp_analysis,
            "iocs": record.ioc_data,
            "timeline": record.timeline,
            "malware": record.malware_findings,
            "files": record.file_findings,
            "threat_intel": record.threat_intel,
        }
