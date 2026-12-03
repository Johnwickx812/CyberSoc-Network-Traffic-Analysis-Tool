"""FastAPI route definitions for SOC Investigation Platform."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.security import get_current_user, get_optional_user, is_safe_path, utcnow_naive
from app.core.upload_validator import UploadValidationError, validate_upload
from app.database.models import (
    AnalystNote,
    AnalysisStatus,
    AuditLog,
    FindingRecord,
    IOCRecord,
    Investigation,
    InvestigationTag,
    ReportRecord,
    User,
)
from app.database.session import get_session
from app.reporting.csv_export import generate_csv_export
from app.reporting.formatters import build_export_filename, format_duration
from app.reporting.json_export import generate_json_export
from app.reporting.pdf import generate_pdf_report
from app.services.analysis_service import AnalysisService

ALLOWED_CSV_DATASETS = {
    "zip",
    "findings",
    "iocs",
    "timeline",
    "connections",
    "dns",
    "http",
    "tls",
    "suricata_alerts",
    "sigma_matches",
}

logger = logging.getLogger(__name__)
router = APIRouter()
settings = get_settings()


class NoteCreateRequest(BaseModel):
    content: str


class InvestigationUpdateRequest(BaseModel):
    title: str | None = None
    description: str | None = None
    tags: list[str] | None = None


def verify_investigation_owner(record, current_user: User):
    if current_user.role == "admin":
        return
    if record.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Forbidden: You do not own this investigation")


async def _run_analysis_task(investigation_id: str):
    from app.database.session import async_session_factory

    async with async_session_factory() as session:
        service = AnalysisService(session)
        try:
            await service.run_analysis(investigation_id)
        except Exception as exc:
            logger.exception("Background investigation analysis failed for %s: %s", investigation_id, exc)


@router.post("/upload")
async def upload_pcap(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    title: str | None = Form(None),
    description: str | None = Form(None),
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    try:
        safe_name, content = await validate_upload(file, settings)
    except UploadValidationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    inv_id = str(uuid.uuid4())
    ext = Path(safe_name).suffix
    stored_name = f"{inv_id}{ext}"
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    file_path = settings.upload_dir / stored_name

    if not is_safe_path(settings.upload_dir, file_path):
        raise HTTPException(status_code=400, detail="Invalid file path")

    with open(file_path, "wb") as f:
        f.write(content)

    service = AnalysisService(session)
    try:
        record = await service.create_investigation(
            filename=stored_name,
            original_filename=safe_name,
            file_path=str(file_path),
            file_size=len(content),
            title=title,
            description=description,
            user=current_user,
        )
    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    background_tasks.add_task(_run_analysis_task, record.id)

    return {
        "analysis_id": record.id,
        "investigation_id": record.id,
        "title": record.title,
        "filename": safe_name,
        "file_size": len(content),
        "status": record.status,
        "message": "PCAP uploaded successfully. Investigation analysis queued.",
    }


@router.post("/analyze/{analysis_id}")
async def analyze_pcap(
    analysis_id: str,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)
    if record.status == "processing":
        return {"analysis_id": analysis_id, "status": "processing", "message": "Analysis already in progress"}

    background_tasks.add_task(_run_analysis_task, analysis_id)
    return {"analysis_id": analysis_id, "status": "processing", "message": "Analysis started"}


# --- INVESTIGATION HISTORY & CRUD ---

@router.get("/investigations")
async def list_investigations(
    search: str | None = Query(None),
    risk: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    query = select(Investigation)
    if current_user.role != "admin":
        query = query.where(Investigation.owner_id == current_user.id)

    if search:
        s_pattern = f"%{search}%"
        query = query.where(
            or_(
                Investigation.title.ilike(s_pattern),
                Investigation.original_filename.ilike(s_pattern),
                Investigation.description.ilike(s_pattern),
                Investigation.owner_username.ilike(s_pattern),
            )
        )

    if risk:
        query = query.where(func.lower(Investigation.risk_classification) == risk.lower())

    if status_filter:
        query = query.where(func.lower(Investigation.status) == status_filter.lower())

    query = query.order_by(Investigation.created_at.desc())

    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_res = await session.execute(count_query)
    total_count = total_res.scalar() or 0

    # Paginate
    offset = (page - 1) * limit
    query = query.offset(offset).limit(limit)
    result = await session.execute(query)
    invs = result.scalars().all()

    items = []
    for inv in invs:
        items.append({
            "id": inv.id,
            "title": inv.title,
            "description": inv.description,
            "original_filename": inv.original_filename,
            "owner_username": inv.owner_username or "Anonymous Analyst",
            "file_size": inv.file_size,
            "status": inv.status,
            "risk_score": inv.risk_score or 0.0,
            "risk_classification": inv.risk_classification or "Informational",
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
            "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
            "packet_count": inv.packet_count or 0,
            "duration_seconds": inv.duration_seconds or 0.0,
        })

    return {
        "items": items,
        "total": total_count,
        "page": page,
        "limit": limit,
        "pages": (total_count + limit - 1) // limit,
    }


@router.get("/investigations/{analysis_id}")
async def get_investigation_detail(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    # Fetch notes & tags
    notes_res = await session.execute(select(AnalystNote).where(AnalystNote.investigation_id == analysis_id).order_by(AnalystNote.created_at.desc()))
    notes = [
        {
            "id": n.id,
            "author_name": n.author_name,
            "content": n.content,
            "created_at": n.created_at.isoformat(),
        }
        for n in notes_res.scalars().all()
    ]

    tags_res = await session.execute(select(InvestigationTag).where(InvestigationTag.investigation_id == analysis_id))
    tags = [t.tag_name for t in tags_res.scalars().all()]

    # Query relational findings, mapping rules, and linked packet evidence records
    from app.database.models import FindingRecord, EvidenceRecord, IncidentRecord
    findings_res = await session.execute(select(FindingRecord).where(FindingRecord.investigation_id == analysis_id))
    db_findings = findings_res.scalars().all()
    findings_list = []
    for f in db_findings:
        ev_res = await session.execute(select(EvidenceRecord).where(EvidenceRecord.finding_id == f.id))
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

    # Query correlated incidents
    incidents_res = await session.execute(select(IncidentRecord).where(IncidentRecord.investigation_id == analysis_id))
    incidents_list = [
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

    return {
        "id": record.id,
        "analysis_id": record.id,
        "title": record.title,
        "description": record.description,
        "original_filename": record.original_filename,
        "owner_username": record.owner_username or "Anonymous Analyst",
        "status": record.status,
        "risk_score": record.risk_score or 0.0,
        "risk_classification": record.risk_classification or "Informational",
        "executive_summary": record.executive_summary,
        "risk_breakdown": record.risk_breakdown,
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
        "mitre_mapping": record.mitre_mapping,
        "dashboard": record.dashboard_data,
        "notes": notes,
        "tags": tags,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "completed_at": record.completed_at.isoformat() if record.completed_at else None,
        "capture_start": record.capture_start.isoformat() if record.capture_start else None,
        "capture_end": record.capture_end.isoformat() if record.capture_end else None,
        "link_layer_type": record.link_layer_type or "Ethernet (10/100/1000)",
        "snap_length": record.snap_length or 65535,
        "visibility_limitations": record.visibility_limitations,
        "relational_findings": findings_list,
        "incidents": incidents_list,
    }


@router.patch("/investigations/{analysis_id}")
async def update_investigation(
    analysis_id: str,
    req: InvestigationUpdateRequest,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    if req.title is not None:
        record.title = req.title.strip()
    if req.description is not None:
        record.description = req.description.strip()

    if req.tags is not None:
        await session.execute(delete(InvestigationTag).where(InvestigationTag.investigation_id == analysis_id))
        for tag_name in req.tags:
            if tag_name.strip():
                session.add(InvestigationTag(id=str(uuid.uuid4()), investigation_id=analysis_id, tag_name=tag_name.strip().lower()))

    await session.commit()
    await service.log_audit(user=current_user, action="INVESTIGATION_UPDATED", resource_type="investigation", resource_id=analysis_id)
    return {"message": "Investigation updated successfully"}


@router.delete("/investigations/{analysis_id}")
async def delete_investigation(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    # Delete storage file
    if record.file_path and Path(record.file_path).exists():
        try:
            Path(record.file_path).unlink(missing_ok=True)
        except Exception as exc:
            logger.warning("Could not delete pcap file: %s", exc)

    await session.delete(record)
    await session.commit()
    await service.log_audit(user=current_user, action="INVESTIGATION_DELETED", resource_type="investigation", resource_id=analysis_id)
    return {"message": "Investigation deleted successfully"}


# --- ANALYST NOTES ---

@router.post("/investigations/{analysis_id}/notes")
async def add_analyst_note(
    analysis_id: str,
    req: NoteCreateRequest,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    if not req.content.strip():
        raise HTTPException(status_code=400, detail="Note content cannot be empty")

    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    note = AnalystNote(
        id=str(uuid.uuid4()),
        investigation_id=analysis_id,
        author_id=current_user.id if current_user else None,
        author_name=current_user.username if current_user else "Analyst",
        content=req.content.strip(),
    )
    session.add(note)
    await session.commit()
    return {"message": "Note added", "note_id": note.id}


@router.delete("/investigations/{analysis_id}/notes/{note_id}")
async def delete_analyst_note(
    analysis_id: str,
    note_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    res = await session.execute(select(AnalystNote).where(AnalystNote.id == note_id, AnalystNote.investigation_id == analysis_id))
    note = res.scalar_one_or_none()
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")

    await session.delete(note)
    await session.commit()
    return {"message": "Note deleted"}


# --- GLOBAL SOC DASHBOARD OVERVIEW ---

@router.get("/dashboard/overview")
async def get_soc_dashboard_overview(
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    # Today start (UTC naive to match DateTime columns in PostgreSQL & SQLite)
    today_start = utcnow_naive().replace(hour=0, minute=0, second=0, microsecond=0)

    if current_user.role == "admin":
        # Total count
        tot_res = await session.execute(select(func.count(Investigation.id)))
        total_investigations = tot_res.scalar() or 0

        # Today count
        today_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.created_at >= today_start))
        investigations_today = today_res.scalar() or 0

        # Active vs Completed
        active_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.status == "processing"))
        active_analyses = active_res.scalar() or 0

        completed_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.status == "completed"))
        completed_analyses = completed_res.scalar() or 0

        # High Risk & Critical Findings
        critical_findings_res = await session.execute(select(func.count(FindingRecord.id)).where(FindingRecord.severity.in_(["CRITICAL", "HIGH"])))
        critical_findings_count = critical_findings_res.scalar() or 0

        high_risk_inv_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.risk_score >= 75.0))
        high_risk_investigations = high_risk_inv_res.scalar() or 0

        # Recent Investigations
        rec_res = await session.execute(select(Investigation).order_by(Investigation.created_at.desc()).limit(6))
    else:
        # Total count
        tot_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.owner_id == current_user.id))
        total_investigations = tot_res.scalar() or 0

        # Today count
        today_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.owner_id == current_user.id, Investigation.created_at >= today_start))
        investigations_today = today_res.scalar() or 0

        # Active vs Completed
        active_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.owner_id == current_user.id, Investigation.status == "processing"))
        active_analyses = active_res.scalar() or 0

        completed_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.owner_id == current_user.id, Investigation.status == "completed"))
        completed_analyses = completed_res.scalar() or 0

        # High Risk & Critical Findings
        critical_findings_res = await session.execute(
            select(func.count(FindingRecord.id))
            .join(Investigation, FindingRecord.investigation_id == Investigation.id)
            .where(Investigation.owner_id == current_user.id, FindingRecord.severity.in_(["CRITICAL", "HIGH"]))
        )
        critical_findings_count = critical_findings_res.scalar() or 0

        high_risk_inv_res = await session.execute(select(func.count(Investigation.id)).where(Investigation.owner_id == current_user.id, Investigation.risk_score >= 75.0))
        high_risk_investigations = high_risk_inv_res.scalar() or 0

        # Recent Investigations
        rec_res = await session.execute(select(Investigation).where(Investigation.owner_id == current_user.id).order_by(Investigation.created_at.desc()).limit(6))
    recent_invs = [
        {
            "id": inv.id,
            "title": inv.title,
            "filename": inv.original_filename,
            "risk_score": inv.risk_score or 0.0,
            "risk_classification": inv.risk_classification or "Informational",
            "status": inv.status,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
        }
        for inv in rec_res.scalars().all()
    ]

    # Recent Critical Alerts
    if current_user.role == "admin":
        alerts_res = await session.execute(
            select(FindingRecord)
            .join(Investigation, FindingRecord.investigation_id == Investigation.id)
            .order_by(FindingRecord.created_at.desc())
            .limit(6)
        )
    else:
        alerts_res = await session.execute(
            select(FindingRecord)
            .join(Investigation, FindingRecord.investigation_id == Investigation.id)
            .where(Investigation.owner_id == current_user.id)
            .order_by(FindingRecord.created_at.desc())
            .limit(6)
        )
    recent_alerts = [
        {
            "id": f.id,
            "title": f.title,
            "severity": f.severity,
            "confidence": f.confidence,
            "source_ip": f.source_ip,
            "destination_ip": f.destination_ip,
            "investigation_id": f.investigation_id,
        }
        for f in alerts_res.scalars().all()
    ]

    return {
        "total_investigations": total_investigations,
        "investigations_today": investigations_today,
        "active_analyses": active_analyses,
        "completed_analyses": completed_analyses,
        "critical_findings_count": critical_findings_count,
        "high_risk_investigations": high_risk_investigations,
        "recent_investigations": recent_invs,
        "recent_alerts": recent_alerts,
    }


# --- REPORT & EXPORT DOWNLOADS ---

@router.get("/report/{analysis_id}")
async def get_report(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)
    if record.status != "completed":
        raise HTTPException(status_code=202, detail=f"Analysis status: {record.status}")

    return await service._build_report_data(record)


@router.get("/report/{analysis_id}/pdf")
async def download_pdf(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    settings.report_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = settings.report_dir / f"report_{record.id}.pdf"
    if not is_safe_path(settings.report_dir, pdf_path):
        raise HTTPException(status_code=400, detail="Invalid report path")

    if not pdf_path.exists():
        if record.status == "completed":
            generate_pdf_report(record.id, await service._build_report_data(record), settings.report_dir)
        else:
            raise HTTPException(status_code=404, detail="PDF report not yet generated")

    filename_std = build_export_filename(record.owner_username, record.title or record.original_filename, record.completed_at, "pdf")
    return FileResponse(pdf_path, filename=filename_std, media_type="application/pdf")


@router.get("/report/{analysis_id}/csv")
async def download_csv(
    analysis_id: str,
    dataset: str = Query("zip"),
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    if dataset not in ALLOWED_CSV_DATASETS:
        raise HTTPException(status_code=400, detail="Invalid CSV dataset requested")

    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    settings.report_dir.mkdir(parents=True, exist_ok=True)
    if dataset == "zip":
        zip_path = settings.report_dir / f"investigation_csvs_{record.id}.zip"
        if not is_safe_path(settings.report_dir, zip_path):
            raise HTTPException(status_code=400, detail="Invalid report path")
        if not zip_path.exists() and record.status == "completed":
            report_data = await service._build_report_data(record)
            generate_csv_export(record.id, report_data, record.ioc_data or {}, settings.report_dir)

        if zip_path.exists():
            zip_filename_std = build_export_filename(record.owner_username, record.title or record.original_filename, record.completed_at, "zip")
            return FileResponse(zip_path, filename=zip_filename_std, media_type="application/zip")

    csv_path = settings.report_dir / f"{dataset}_{record.id}.csv"
    if not is_safe_path(settings.report_dir, csv_path):
        raise HTTPException(status_code=400, detail="Invalid report path")
    if not csv_path.exists() and record.status == "completed":
        report_data = await service._build_report_data(record)
        generate_csv_export(record.id, report_data, record.ioc_data or {}, settings.report_dir)
    if not csv_path.exists():
        csv_path = settings.report_dir / f"iocs_{record.id}.csv"

    if not csv_path.exists():
        raise HTTPException(status_code=404, detail="CSV dataset report not yet generated")

    csv_filename_std = build_export_filename(record.owner_username, f"{record.title or record.original_filename}_{dataset}", record.completed_at, "csv")
    return FileResponse(csv_path, filename=csv_filename_std, media_type="text/csv")


@router.get("/report/{analysis_id}/json")
async def download_json(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    settings.report_dir.mkdir(parents=True, exist_ok=True)
    json_path = settings.report_dir / f"report_{record.id}.json"
    if not is_safe_path(settings.report_dir, json_path):
        raise HTTPException(status_code=400, detail="Invalid report path")

    if not json_path.exists() and record.status == "completed":
        generate_json_export(record.id, await service._build_report_data(record), settings.report_dir)

    if not json_path.exists():
        raise HTTPException(status_code=404, detail="JSON report not yet generated")

    json_filename_std = build_export_filename(record.owner_username, record.title or record.original_filename, record.completed_at, "json")
    return FileResponse(json_path, filename=json_filename_std, media_type="application/json")


# --- AUDIT LOGS ---

@router.get("/audit-logs")
async def list_audit_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(30, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    query = select(AuditLog)
    if current_user.role != "admin":
        query = query.where(AuditLog.user_id == current_user.id)
    query = query.order_by(AuditLog.timestamp.desc())
    offset = (page - 1) * limit
    res = await session.execute(query.offset(offset).limit(limit))
    logs = res.scalars().all()

    if current_user.role == "admin":
        tot_res = await session.execute(select(func.count(AuditLog.id)))
    else:
        tot_res = await session.execute(select(func.count(AuditLog.id)).where(AuditLog.user_id == current_user.id))
    total = tot_res.scalar() or 0

    return {
        "items": [
            {
                "id": l.id,
                "username": l.username,
                "action": l.action,
                "resource_type": l.resource_type,
                "resource_id": l.resource_id,
                "details": l.details,
                "timestamp": l.timestamp.isoformat(),
            }
            for l in logs
        ],
        "total": total,
        "page": page,
        "limit": limit,
    }


# --- LEGACY COMPATIBILITY ENDPOINTS ---

@router.get("/ioc/{analysis_id}")
async def get_iocs(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)
    return record.ioc_data or {}


@router.get("/timeline/{analysis_id}")
async def get_timeline(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)
    return {"events": record.timeline or [], "total": len(record.timeline or [])}


@router.get("/summary/{analysis_id}")
async def get_summary(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)
    return {
        "analysis_id": analysis_id,
        "filename": record.original_filename,
        "executive_summary": record.executive_summary,
        "risk_score": record.risk_score,
        "risk_classification": record.risk_classification,
        "status": record.status,
    }


@router.get("/dashboard/{analysis_id}")
async def get_dashboard(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)

    return {
        "analysis_id": analysis_id,
        "filename": record.original_filename,
        "status": record.status,
        "dashboard": record.dashboard_data or {},
        "risk_score": record.risk_score,
        "risk_classification": record.risk_classification,
        "executive_summary": record.executive_summary,
        "network": record.network_overview,
        "dns": record.dns_analysis,
        "http": record.http_analysis,
        "tls": record.tls_analysis,
        "malware": record.malware_findings,
        "threat_intel": record.threat_intel,
    }


@router.get("/status/{analysis_id}")
async def get_status(
    analysis_id: str,
    session: AsyncSession = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    service = AnalysisService(session)
    record = await service.get_investigation(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    verify_investigation_owner(record, current_user)
    return {
        "analysis_id": analysis_id,
        "status": record.status,
        "error": record.error_message,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "completed_at": record.completed_at.isoformat() if record.completed_at else None,
    }
