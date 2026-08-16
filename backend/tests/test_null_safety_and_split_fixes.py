"""Regression & Null-Safety Unit Tests for SOC PCAP Analyzer.

Verifies that all split/rsplit methods, AI summary services, threat intelligence,
and report export routines are 100% null-safe and handle None values without throwing
'NoneType' object has no attribute 'split'.
"""

import pytest
import struct
from pathlib import Path
from unittest.mock import MagicMock, AsyncMock, patch

from app.analyzers.network import _is_private as net_is_private
from app.analyzers.malware.hunter import _is_private as mal_is_private
from app.analyzers.ioc.extractor import _is_private_ip as extractor_is_private_ip
from app.reporting.narrative import _is_private as narrative_is_private
from app.analyzers.dns.analyzer import (
    _domain_entropy,
    _is_dga_candidate,
    _get_parent_domain,
    DNSAnalyzer,
)
from app.analyzers.base import _flatten_layer
from app.analyzers.http.analyzer import HTTPAnalyzer
from app.analyzers.smtp.analyzer import SMTPAnalyzer
from app.reporting.formatters import sanitize_filename_part, build_export_filename
from app.services.ai_summary_service import generate_ai_summary, generate_fallback_summary


def test_is_private_helpers_null_safety():
    """Verify that all IP helper functions handle None and invalid types without throwing exceptions."""
    invalid_inputs = [None, "", 123, [], {}, True]
    for inp in invalid_inputs:
        assert net_is_private(inp) is False
        assert mal_is_private(inp) is False
        assert extractor_is_private_ip(inp) is False
        assert narrative_is_private(inp) is False


def test_dns_helpers_null_safety():
    """Verify DNS helper routines handle None and edge case strings safely."""
    invalid_inputs = [None, "", 123, [], {}, False]
    for inp in invalid_inputs:
        assert _domain_entropy(inp) == 0.0
        assert _is_dga_candidate(inp) is False
        assert _get_parent_domain(inp) == ""

    # Test edge case domain strings
    assert _domain_entropy("...") == 0.0
    assert _get_parent_domain("com") == "com"
    assert _get_parent_domain("example.com") == "example.com"
    assert _get_parent_domain("sub.example.com") == "example.com"


def test_base_flatten_layer_null_safety():
    """Verify recursive dictionary flattening handles None keys and values gracefully."""
    bad_dict = {None: None, "key.with.dots": None, 123: "val"}
    result = {}
    _flatten_layer(bad_dict, result)
    assert isinstance(result, dict)


def test_formatters_null_safety():
    """Verify filename sanitization and export filename builder handle None values."""
    assert sanitize_filename_part(None, default="fallback") == "fallback"
    assert sanitize_filename_part("", default="fallback") == "fallback"
    assert sanitize_filename_part(12345) == "12345"

    fn = build_export_filename(None, None, None, "pdf")
    assert fn.startswith("analyst_investigation_")
    assert fn.endswith(".pdf")


@pytest.mark.asyncio
async def test_generate_ai_summary_null_handling():
    """Test AI summary generation when Gemini returns None response or malformed payload."""
    with patch("google.genai.Client") as mock_client_cls:
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        
        # Scenario 1: Gemini response text is None
        mock_resp = MagicMock()
        mock_resp.text = None
        mock_client.models.generate_content.return_value = mock_resp

        res = await generate_ai_summary([], {}, [], {}, [], filename="test.pcap")
        assert res is not None
        assert "executive_summary" in res

        # Scenario 2: Gemini response returns JSON with None values inside
        mock_resp.text = '```json\n{"executive_summary": null, "analyst_summary": null, "key_findings_summary": null}\n```'
        res2 = await generate_ai_summary([], {}, [], {}, [], filename="test.pcap")
        assert res2["executive_summary"] is not None
        assert isinstance(res2["key_findings_summary"], list)


@pytest.mark.asyncio
async def test_full_analysis_pipeline_null_safety(tmp_path):
    """Run an end-to-end analysis on a dummy PCAP file with empty/null fields to ensure 0 crashes."""
    from app.database.session import init_db, async_session_factory
    from app.services.analysis_service import AnalysisService

    await init_db()

    # Create dummy PCAP file
    pcap_file = tmp_path / "dummy.pcap"
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1000, 0, 14, 14)
    # Minimal Ethernet + IP frame with dummy payload
    eth_ip_frame = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    pcap_file.write_bytes(header + pkt_hdr + eth_ip_frame)

    async with async_session_factory() as session:
        service = AnalysisService(session)
        inv = await service.create_investigation(
            filename="dummy.pcap",
            original_filename="dummy.pcap",
            file_path=str(pcap_file),
            file_size=len(header + pkt_hdr + eth_ip_frame),
            title=None,
            description=None,
            user=None,
        )

        completed_inv = await service.run_analysis(inv.id)
        assert completed_inv.status == "completed"
        assert completed_inv.risk_score >= 0.0

        # Verify PDF, JSON, and CSV export outputs exist on disk via ReportRecord query
        from sqlalchemy import select
        from app.database.models import ReportRecord
        res = await session.execute(select(ReportRecord).where(ReportRecord.investigation_id == inv.id))
        reports = {r.report_type: r.filepath for r in res.scalars().all()}

        assert "pdf" in reports and Path(reports["pdf"]).exists()
        assert "json" in reports and Path(reports["json"]).exists()
        assert "zip" in reports and Path(reports["zip"]).exists()


def test_correlation_engine_null_finding_key():
    """Verify CorrelationEngine handles findings missing the 'finding' key without raising TypeError on string join."""
    from app.analyzers.correlation import CorrelationEngine
    correlator = CorrelationEngine()
    findings = [
        {"id": "f1", "source_ip": "192.168.1.100", "title": "Suspected Beaconing", "severity": "HIGH", "category": "beaconing"},
        {"id": "f2", "source_ip": "192.168.1.100", "category": "general", "severity": "MEDIUM"},  # 'finding' and 'title' missing
    ]
    incidents = correlator.correlate("test-inv-id", findings, {}, [])
    assert len(incidents) > 0
    assert "192.168.1.100" in incidents[0]["title"]

