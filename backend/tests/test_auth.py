"""Unit tests for authentication and security."""

from __future__ import annotations

import uuid
import pytest
from httpx import ASGITransport, AsyncClient

from app.core.security import hash_password, verify_password
from app.main import app


def test_password_hashing():
    pwd = "SecretPassword123!"
    hashed = hash_password(pwd)
    assert hashed != pwd
    assert verify_password(pwd, hashed) is True
    assert verify_password("WrongPassword", hashed) is False


@pytest.mark.asyncio
async def test_auth_flow():
    rand_id = uuid.uuid4().hex[:8]
    username = f"user_{rand_id}"
    email = f"user_{rand_id}@soc.local"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Register user
        reg_resp = await ac.post(
            "/api/v1/auth/register",
            json={
                "username": username,
                "email": email,
                "password": "Password123!",
                "role": "analyst",
            },
        )
        assert reg_resp.status_code == 200, reg_resp.text
        data = reg_resp.json()
        assert data["username"] == username
        assert data["role"] == "analyst"

        # Login user
        login_resp = await ac.post(
            "/api/v1/auth/login",
            json={"username": username, "password": "Password123!"},
        )
        assert login_resp.status_code == 200, login_resp.text
        token_data = login_resp.json()
        assert "access_token" in token_data
        token = token_data["access_token"]

        # Get profile
        me_resp = await ac.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200
        me_data = me_resp.json()
        assert me_data["username"] == username
