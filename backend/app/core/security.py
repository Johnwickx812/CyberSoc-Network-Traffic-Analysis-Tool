"""Security utilities for safe file handling, password hashing, and JWT auth."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.database.models import User, UserRole
from app.database.session import get_session

logger = logging.getLogger(__name__)
settings = get_settings()
security_bearer = HTTPBearer(auto_error=False)


def sanitize_filename(filename: str) -> str:
    """Remove path traversal and dangerous characters from filename."""
    name = Path(filename).name
    name = re.sub(r"[^\w.\-]", "_", name)
    name = name.lstrip(".")
    if not name:
        raise ValueError("Invalid filename")
    return name


def is_safe_path(base: Path, target: Path) -> bool:
    """Ensure target path stays within base directory."""
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(user_id: str, username: str, role: str, expires_delta: timedelta | None = None) -> str:
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(hours=settings.jwt_expiration_hours)

    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    except Exception as exc:
        logger.warning("JWT verification failed: %s", exc)
        return None


async def get_current_user(
    auth: HTTPAuthorizationCredentials | None = Depends(security_bearer),
    session: AsyncSession = Depends(get_session),
) -> User:
    if not auth or not auth.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(auth.credentials)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload["sub"]
    result = await session.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or not found",
        )

    return user


async def get_optional_user(
    auth: HTTPAuthorizationCredentials | None = Depends(security_bearer),
    session: AsyncSession = Depends(get_session),
) -> User | None:
    if not auth or not auth.credentials:
        return None
    payload = decode_access_token(auth.credentials)
    if not payload or "sub" not in payload:
        return None
    user_id = payload["sub"]
    result = await session.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()


def require_role(required_role: str):
    async def _role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role != required_role and current_user.role != UserRole.ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access forbidden. Required role: {required_role}",
            )
        return current_user

    return _role_checker


def utcnow_naive() -> datetime:
    """Return current UTC datetime without tzinfo to match SQLAlchemy DateTime columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def sanitize_error_message(message: str, settings_obj=None) -> str:
    """Strip internal filesystem paths from error messages returned by APIs."""
    cfg = settings_obj or settings
    cleaned = str(message)
    for path_val in (cfg.upload_dir, cfg.report_dir, cfg.base_dir):
        path_str = str(path_val.resolve())
        if path_str in cleaned:
            cleaned = cleaned.replace(path_str, "<server-path>")
        raw_str = str(path_val)
        if raw_str in cleaned:
            cleaned = cleaned.replace(raw_str, "<server-path>")
    return cleaned


async def init_default_admin(session: AsyncSession) -> None:
    """Ensure an initial admin account exists when configured or in local development."""
    from sqlalchemy import or_

    admin_username = settings.default_admin_username.strip() or "admin"
    admin_email = settings.default_admin_email.strip().lower() or "soc@gmail.com"

    result = await session.execute(
        select(User).where(
            or_(User.email == admin_email, User.username == admin_username, User.role == UserRole.ADMIN.value)
        )
    )
    existing_admin = result.scalars().first()
    if existing_admin:
        logger.info("Admin user verified: %s", existing_admin.username)
        return

    admin_password = settings.default_admin_password
    if not admin_password:
        if settings.is_production:
            logger.warning("DEFAULT_ADMIN_PASSWORD is not set in production; skipping default admin seeding.")
            return
        admin_password = "Password"

    admin_user = User(
        id=str(uuid.uuid4()),
        username=admin_username,
        email=admin_email,
        password_hash=hash_password(admin_password),
        role=UserRole.ADMIN.value,
        is_active=True,
        created_at=utcnow_naive(),
    )
    session.add(admin_user)
    await session.commit()
    logger.info("Initial admin user created: %s", admin_username)


