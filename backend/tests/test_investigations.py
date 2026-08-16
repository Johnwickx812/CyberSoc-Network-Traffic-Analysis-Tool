"""Unit tests for investigation history, notes, and search APIs."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app


@pytest.mark.asyncio
async def test_investigation_endpoints():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Register and login to get JWT token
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
        assert login_resp.status_code == 200
        token = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Fetch dashboard overview
        dash_resp = await ac.get("/api/v1/dashboard/overview", headers=headers)
        assert dash_resp.status_code == 200
        dash_data = dash_resp.json()
        assert "total_investigations" in dash_data
        assert "critical_findings_count" in dash_data

        # 2. List investigations
        list_resp = await ac.get("/api/v1/investigations", headers=headers)
        assert list_resp.status_code == 200
        list_data = list_resp.json()
        assert "items" in list_data

        # 3. List audit logs
        audit_resp = await ac.get("/api/v1/audit-logs", headers=headers)
        assert audit_resp.status_code == 200
        audit_data = audit_resp.json()
        assert "items" in audit_data
