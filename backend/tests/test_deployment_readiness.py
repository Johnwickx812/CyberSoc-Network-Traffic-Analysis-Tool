"""Deployment readiness, CORS, security, DB URL normalization, and report regeneration tests."""

from __future__ import annotations

import struct
import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings, get_settings
from app.database.session import init_db
from app.main import app


def _build_valid_test_pcap() -> bytes:
    """Build a valid minimal PCAP containing one Ethernet/IPv4/TCP SYN packet."""
    global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    # Ethernet (14B) + IPv4 (20B) + TCP (20B) = 54 bytes
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        1,
        0,
        64,
        6,
        0,
        bytes([192, 168, 1, 10]),
        bytes([93, 184, 216, 34]),
    )
    tcp_header = struct.pack("!HHIIHHHH", 54321, 443, 1000, 0, 0x5002, 65535, 0, 0)
    frame = eth + ip_header + tcp_header
    pkt_header = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    return global_header + pkt_header + frame


def test_postgres_url_normalization():
    s1 = Settings(postgres_url="postgres://user:pass@host.render.com:5432/soc?sslmode=require")
    assert s1.effective_database_url == "postgresql+asyncpg://user:pass@host.render.com:5432/soc"
    assert s1.database_connect_args == {"ssl": "require"}
    assert s1.is_pooler_database is False

    # Neon pooled connection string with channel_binding=require
    s_neon_pool = Settings(
        postgres_url=(
            "postgresql://neondb_owner:secret@ep-cool-morning-123456-pooler.us-east-2.aws.neon.tech"
            "/neondb?sslmode=require&channel_binding=require"
        )
    )
    assert (
        s_neon_pool.effective_database_url
        == "postgresql+asyncpg://neondb_owner:secret@ep-cool-morning-123456-pooler.us-east-2.aws.neon.tech/neondb"
    )
    assert s_neon_pool.is_pooler_database is True
    assert s_neon_pool.database_connect_args == {
        "ssl": "require",
        "statement_cache_size": 0,
        "prepared_statement_cache_size": 0,
    }

    # Neon direct connection string without explicit sslmode defaults SSL to require
    s_neon_direct = Settings(
        postgres_url="postgresql://neondb_owner:secret@ep-cool-morning-123456.us-east-2.aws.neon.tech/neondb"
    )
    assert s_neon_direct.is_pooler_database is False
    assert s_neon_direct.database_connect_args == {"ssl": "require"}

    # Explicit pooler override for custom PgBouncer hostnames
    s_custom_pooler = Settings(
        postgres_url="postgresql://user:pass@custom-pgbouncer.internal:6432/soc?sslmode=require",
        postgres_pooler_mode=True,
    )
    assert s_custom_pooler.is_pooler_database is True
    assert s_custom_pooler.database_connect_args == {
        "ssl": "require",
        "statement_cache_size": 0,
        "prepared_statement_cache_size": 0,
    }

    s2 = Settings(postgres_url="postgresql://user:pass@localhost:5432/soc")
    assert s2.effective_database_url == "postgresql+asyncpg://user:pass@localhost:5432/soc"
    assert s2.database_connect_args == {}

    s3 = Settings(postgres_url=None, database_url="sqlite+aiosqlite:///./soc_analyzer.db")
    assert s3.effective_database_url == "sqlite+aiosqlite:///./soc_analyzer.db"
    assert s3.database_connect_args == {}


def test_neon_async_engine_creation():
    from sqlalchemy.ext.asyncio import create_async_engine

    s = Settings(
        postgres_url=(
            "postgresql://neondb_owner:secret@ep-cool-morning-123456-pooler.us-east-2.aws.neon.tech"
            "/neondb?sslmode=require&channel_binding=require"
        )
    )
    eng = create_async_engine(
        s.effective_database_url,
        pool_pre_ping=True,
        pool_recycle=240,
        pool_size=5,
        max_overflow=10,
        pool_timeout=30,
        connect_args=s.database_connect_args,
    )
    assert eng.dialect.driver == "asyncpg"


def test_cors_origins_parsing():
    s = Settings(cors_origins="https://cybersoc.vercel.app/, http://localhost:3000 , *")
    assert s.cors_origins_list == ["https://cybersoc.vercel.app", "http://localhost:3000"]


@pytest.mark.asyncio
async def test_health_and_readiness():
    await init_db()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r1 = await ac.get("/health")
        assert r1.status_code == 200
        assert r1.json()["status"] == "healthy"

        r2 = await ac.get("/health/ready")
        assert r2.status_code == 200
        assert r2.json()["database"] == "connected"


@pytest.mark.asyncio
async def test_cors_preflight_behavior():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        allowed_resp = await ac.options(
            "/api/v1/auth/login",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert allowed_resp.status_code == 200
        assert allowed_resp.headers.get("access-control-allow-origin") == "http://localhost:3000"

        blocked_resp = await ac.options(
            "/api/v1/auth/login",
            headers={
                "Origin": "https://evil.example.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert blocked_resp.headers.get("access-control-allow-origin") is None


@pytest.mark.asyncio
async def test_end_to_end_upload_analysis_and_ephemeral_report_regeneration():
    await init_db()
    settings = get_settings()
    rand_id = uuid.uuid4().hex[:8]
    username = f"deploy_tester_{rand_id}"
    email = f"deploy_{rand_id}@soc.local"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        reg = await ac.post(
            "/api/v1/auth/register",
            json={"username": username, "email": email, "password": "Password123!", "role": "analyst"},
        )
        assert reg.status_code == 200

        login = await ac.post("/api/v1/auth/login", json={"username": username, "password": "Password123!"})
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        pcap_bytes = _build_valid_test_pcap()
        upload = await ac.post(
            "/api/v1/upload",
            files={"file": ("capture.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
            headers=headers,
        )
        assert upload.status_code == 200
        inv_id = upload.json()["investigation_id"]

        # Trigger analysis explicitly via API and verify completion
        analyze = await ac.post(f"/api/v1/analyze/{inv_id}", headers=headers)
        assert analyze.status_code == 200

        status_resp = await ac.get(f"/api/v1/status/{inv_id}", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "completed"

        # Verify PDF, CSV (zip + iocs), JSON download
        pdf_resp = await ac.get(f"/api/v1/report/{inv_id}/pdf", headers=headers)
        assert pdf_resp.status_code == 200
        assert pdf_resp.content.startswith(b"%PDF")

        csv_zip_resp = await ac.get(f"/api/v1/report/{inv_id}/csv?dataset=zip", headers=headers)
        assert csv_zip_resp.status_code == 200
        assert csv_zip_resp.headers["content-type"] == "application/zip"

        csv_iocs_resp = await ac.get(f"/api/v1/report/{inv_id}/csv?dataset=iocs", headers=headers)
        assert csv_iocs_resp.status_code == 200

        json_resp = await ac.get(f"/api/v1/report/{inv_id}/json", headers=headers)
        assert json_resp.status_code == 200
        assert json_resp.json()["investigation_id"] == inv_id

        # Reject invalid dataset parameter (path traversal guard)
        bad_csv = await ac.get(f"/api/v1/report/{inv_id}/csv?dataset=../../etc/passwd", headers=headers)
        assert bad_csv.status_code == 400

        # Simulate ephemeral Render restart: remove generated files on disk, verify regeneration from DB
        for fpath in settings.report_dir.glob(f"*{inv_id}*"):
            fpath.unlink(missing_ok=True)

        pdf_regen = await ac.get(f"/api/v1/report/{inv_id}/pdf", headers=headers)
        assert pdf_regen.status_code == 200
        assert pdf_regen.content.startswith(b"%PDF")

        csv_regen = await ac.get(f"/api/v1/report/{inv_id}/csv?dataset=zip", headers=headers)
        assert csv_regen.status_code == 200

        json_regen = await ac.get(f"/api/v1/report/{inv_id}/json", headers=headers)
        assert json_regen.status_code == 200

        # Clean up created investigation
        del_resp = await ac.delete(f"/api/v1/investigations/{inv_id}", headers=headers)
        assert del_resp.status_code == 200
