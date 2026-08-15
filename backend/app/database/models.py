"""SQLAlchemy database models."""

from datetime import datetime
from enum import Enum

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class AnalysisStatus(str, Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class Base(DeclarativeBase):
    pass


class AnalysisRecord(Base):
    __tablename__ = "analyses"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    filename: Mapped[str] = mapped_column(String(512))
    original_filename: Mapped[str] = mapped_column(String(512))
    file_path: Mapped[str] = mapped_column(String(1024))
    file_size: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), default=AnalysisStatus.PENDING.value)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Analysis results stored as JSON
    network_overview: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    dns_analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    http_analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    tls_analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ftp_analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    smtp_analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ioc_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    timeline: Mapped[list | None] = mapped_column(JSON, nullable=True)
    malware_findings: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    file_findings: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    threat_intel: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_classification: Mapped[str | None] = mapped_column(String(32), nullable=True)
    executive_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    dashboard_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
