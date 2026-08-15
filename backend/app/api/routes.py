"""FastAPI route definitions."""

from __future__ import annotations

import logging
import uuid
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.security import is_safe_path
from app.core.upload_validator import UploadValidationError, validate_upload
from app.database.session import get_session
from app.services.analysis_service import AnalysisService

logger = logging.getLogger(__name__)
router = APIRouter()
settings = get_settings()


async def _run_analysis_task(analysis_id: str):
    from app.database.session import async_session_factory

    async with async_session_factory() as session:
        service = AnalysisService(session)
        try:
            await service.run_analysis(analysis_id)
        except Exception as exc:
            logger.error("Background analysis failed: %s", exc)


@router.post("/upload")
async def upload_pcap(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    session: AsyncSession = Depends(get_session),
):
    try:
        safe_name, content = await validate_upload(file, settings)
    except UploadValidationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    analysis_id = str(uuid.uuid4())
    ext = Path(safe_name).suffix
    stored_name = f"{analysis_id}{ext}"
    file_path = settings.upload_dir / stored_name

    if not is_safe_path(settings.upload_dir, file_path):
        raise HTTPException(status_code=400, detail="Invalid file path")

    with open(file_path, "wb") as f:
        f.write(content)

    service = AnalysisService(session)
    record = await service.create_analysis(
        filename=stored_name,
        original_filename=safe_name,
        file_path=str(file_path),
        file_size=len(content),
    )

    background_tasks.add_task(_run_analysis_task, record.id)

    return {
        "analysis_id": record.id,
        "filename": safe_name,
        "file_size": len(content),
        "status": record.status,
        "message": "File uploaded successfully. Analysis started.",
    }


@router.post("/analyze/{analysis_id}")
async def analyze_pcap(
    analysis_id: str,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if record.status == "processing":
        return {"analysis_id": analysis_id, "status": "processing", "message": "Analysis already in progress"}
    if record.status == "completed":
        return {"analysis_id": analysis_id, "status": "completed", "message": "Analysis already completed"}

    background_tasks.add_task(_run_analysis_task, analysis_id)
    return {"analysis_id": analysis_id, "status": "processing", "message": "Analysis started"}


@router.get("/report/{analysis_id}")
async def get_report(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if record.status != "completed":
        raise HTTPException(status_code=202, detail=f"Analysis status: {record.status}")

    return service._build_report_data(record)


@router.get("/report/{analysis_id}/pdf")
async def download_pdf(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")

    pdf_path = settings.report_dir / f"report_{analysis_id}.pdf"
    if not pdf_path.exists():
        raise HTTPException(status_code=404, detail="PDF report not yet generated")
    return FileResponse(pdf_path, filename=f"soc_report_{analysis_id}.pdf", media_type="application/pdf")


@router.get("/report/{analysis_id}/csv")
async def download_csv(analysis_id: str, session: AsyncSession = Depends(get_session)):
    csv_path = settings.report_dir / f"iocs_{analysis_id}.csv"
    if not csv_path.exists():
        raise HTTPException(status_code=404, detail="CSV report not yet generated")
    return FileResponse(csv_path, filename=f"iocs_{analysis_id}.csv", media_type="text/csv")


@router.get("/ioc/{analysis_id}")
async def get_iocs(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if record.status != "completed":
        raise HTTPException(status_code=202, detail=f"Analysis status: {record.status}")
    return record.ioc_data or {}


@router.get("/timeline/{analysis_id}")
async def get_timeline(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if record.status != "completed":
        raise HTTPException(status_code=202, detail=f"Analysis status: {record.status}")
    return {"events": record.timeline or [], "total": len(record.timeline or [])}


@router.get("/summary/{analysis_id}")
async def get_summary(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")
    if record.status != "completed":
        raise HTTPException(status_code=202, detail=f"Analysis status: {record.status}")
    return {
        "analysis_id": analysis_id,
        "filename": record.original_filename,
        "executive_summary": record.executive_summary,
        "risk_score": record.risk_score,
        "risk_classification": record.risk_classification,
        "status": record.status,
        "completed_at": record.completed_at.isoformat() if record.completed_at else None,
    }


@router.get("/dashboard/{analysis_id}")
async def get_dashboard(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")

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
async def get_status(analysis_id: str, session: AsyncSession = Depends(get_session)):
    service = AnalysisService(session)
    record = await service.get_analysis(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return {
        "analysis_id": analysis_id,
        "status": record.status,
        "error": record.error_message,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "completed_at": record.completed_at.isoformat() if record.completed_at else None,
    }
