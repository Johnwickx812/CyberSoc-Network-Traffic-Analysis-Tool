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
        # Register and login test user to authenticate all integration tests
        import uuid
        rand_id = uuid.uuid4().hex[:8]
        username = f"user_{rand_id}"
        email = f"user_{rand_id}@soc.local"
        await ac.post(
            "/api/v1/auth/register",
            json={
                "username": username,
                "email": email,
                "password": "Password123!",
                "role": "analyst",
            },
        )
        login_resp = await ac.post(
            "/api/v1/auth/login",
            json={"username": username, "password": "Password123!"},
        )
        token = login_resp.json()["access_token"]
        ac.headers.update({"Authorization": f"Bearer {token}"})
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
