"""FastAPI application entry point for SOC PCAP Investigation Platform."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.auth_routes import router as auth_router
from app.api.routes import router as api_router
from app.config import get_settings
from app.core.security import init_default_admin
from app.database.session import async_session_factory, engine, init_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)
settings = get_settings()

_DEFAULT_JWT_SECRET = "soc-secret-jwt-key-change-me-in-production"


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing SOC PCAP Investigation Platform v%s (%s)", settings.app_version, settings.environment)
    if settings.is_production and (not settings.jwt_secret_key or settings.jwt_secret_key == _DEFAULT_JWT_SECRET):
        raise RuntimeError("JWT_SECRET_KEY must be set to a strong secret in production.")
    if settings.is_production and not settings.cors_origins_list and not settings.cors_origin_regex:
        logger.warning("No CORS_ORIGINS configured in production; cross-origin browser requests will be blocked.")
    await init_db()
    async with async_session_factory() as session:
        await init_default_admin(session)
    yield
    await engine.dispose()
    logger.info("Platform shutting down gracefully")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Production-Grade Persistent SOC Investigation & PCAP Analysis Platform",
    lifespan=lifespan,
)

cors_kwargs: dict = {
    "allow_origins": settings.cors_origins_list,
    "allow_credentials": True,
    "allow_methods": ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    "allow_headers": ["Authorization", "Content-Type", "Accept"],
    "expose_headers": ["Content-Disposition"],
}
if settings.cors_origin_regex:
    cors_kwargs["allow_origin_regex"] = settings.cors_origin_regex

app.add_middleware(CORSMiddleware, **cors_kwargs)

app.include_router(auth_router, prefix="/api/v1")
app.include_router(api_router, prefix="/api/v1")


@app.get("/health")
async def health():
    return {"status": "healthy", "platform": settings.app_name, "version": settings.app_version}


@app.get("/health/ready")
async def health_ready():
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        logger.error("Database readiness check failed: %s", exc)
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"status": "ready", "database": "connected", "platform": settings.app_name}
