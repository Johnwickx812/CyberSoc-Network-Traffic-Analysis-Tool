"""FastAPI application entry point for SOC PCAP Investigation Platform."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.auth_routes import router as auth_router
from app.api.routes import router as api_router
from app.config import get_settings
from app.core.security import init_default_admin
from app.database.session import async_session_factory, init_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing SOC PCAP Investigation Platform v%s", settings.app_version)
    await init_db()
    async with async_session_factory() as session:
        await init_default_admin(session)
    yield
    logger.info("Platform shutting down gracefully")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Production-Grade Persistent SOC Investigation & PCAP Analysis Platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router, prefix="/api/v1")
app.include_router(api_router, prefix="/api/v1")


@app.get("/health")
async def health():
    return {"status": "healthy", "platform": settings.app_name, "version": settings.app_version}
