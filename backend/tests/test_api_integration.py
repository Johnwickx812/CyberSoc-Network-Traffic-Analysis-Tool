"""Integration tests for API endpoints."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.database.session import init_db


@pytest.fixture
async def client():
    await init_db()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.mark.asyncio
async def test_health(client):
    resp = await client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"


@pytest.mark.asyncio
async def test_upload_invalid_file(client):
    resp = await client.post(
        "/api/v1/upload",
        files={"file": ("test.exe", b"invalid content", "application/octet-stream")},
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_upload_valid_pcap(client):
    import struct
    content = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    content += struct.pack("<IIII", 1000, 0, 0, 0)

    resp = await client.post(
        "/api/v1/upload",
        files={"file": ("test.pcap", content, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "analysis_id" in data
    assert data["status"] == "pending"


@pytest.mark.asyncio
async def test_get_nonexistent_analysis(client):
    resp = await client.get("/api/v1/status/nonexistent-id")
    assert resp.status_code == 404
