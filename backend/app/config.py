"""Application configuration."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "SOC PCAP Analyzer"
    app_version: str = "1.0.0"
    debug: bool = False

    # Database
    database_url: str = "sqlite+aiosqlite:///./soc_analyzer.db"
    postgres_url: str | None = None

    # Paths
    base_dir: Path = Path(__file__).resolve().parent.parent.parent
    upload_dir: Path = base_dir / "uploads"
    report_dir: Path = base_dir / "reports"

    # Upload limits
    max_upload_size_mb: int = 500
    allowed_extensions: tuple[str, ...] = (".pcap", ".pcapng")

    # Security
    jwt_secret_key: str = "soc-secret-jwt-key-change-me-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24

    # Threat intel API keys & AI services
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    otx_api_key: str | None = None
    gemini_api_key: str | None = None

    # Analysis
    max_packets: int = 500_000
    beacon_min_connections: int = 10
    beacon_jitter_threshold: float = 0.3

    @property
    def effective_database_url(self) -> str:
        return self.postgres_url or self.database_url


@lru_cache
def get_settings() -> Settings:
    return Settings()
