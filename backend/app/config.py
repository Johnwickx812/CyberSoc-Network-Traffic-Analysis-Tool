"""Application configuration."""

import json
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "SOC PCAP Analyzer"
    app_version: str = "1.0.0"
    environment: str = "development"
    debug: bool = False

    # Database
    database_url: str = "sqlite+aiosqlite:///./soc_analyzer.db"
    postgres_url: str | None = None
    postgres_pooler_mode: bool | None = None

    # CORS (comma-separated origins or JSON list; set to Vercel domain in production)
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173"
    cors_origin_regex: str | None = None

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
    default_admin_username: str = "admin"
    default_admin_email: str = "soc@gmail.com"
    default_admin_password: str | None = None

    # Threat intel API keys & AI services
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    otx_api_key: str | None = None
    gemini_api_key: str | None = None
    misp_verify_ssl: bool = True

    # Analysis
    max_packets: int = 500_000
    beacon_min_connections: int = 10
    beacon_jitter_threshold: float = 0.3

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"

    @property
    def cors_origins_list(self) -> list[str]:
        raw = (self.cors_origins or "").strip()
        if not raw:
            return []
        if raw.startswith("["):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    return [str(o).strip().rstrip("/") for o in parsed if str(o).strip() and str(o).strip() != "*"]
            except json.JSONDecodeError:
                pass
        return [o.strip().rstrip("/") for o in raw.split(",") if o.strip() and o.strip() != "*"]

    @property
    def effective_database_url(self) -> str:
        raw_url = (self.postgres_url or self.database_url).strip()
        if raw_url.startswith("postgres://"):
            raw_url = "postgresql+asyncpg://" + raw_url[len("postgres://"):]
        elif raw_url.startswith("postgresql://"):
            raw_url = "postgresql+asyncpg://" + raw_url[len("postgresql://"):]

        if raw_url.startswith("postgresql+asyncpg://"):
            parts = urlsplit(raw_url)
            unsupported_asyncpg_params = {
                "sslmode",
                "channel_binding",
                "pgbouncer",
                "gssencmode",
                "options",
                "connect_timeout",
            }
            query_params = [
                (k, v)
                for k, v in parse_qsl(parts.query, keep_blank_values=True)
                if k.lower() not in unsupported_asyncpg_params
            ]
            return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query_params), parts.fragment))
        return raw_url

    @property
    def is_pooler_database(self) -> bool:
        if self.postgres_pooler_mode is not None:
            return self.postgres_pooler_mode
        raw_url = (self.postgres_url or self.database_url).strip()
        if not raw_url.startswith(("postgres://", "postgresql://", "postgresql+asyncpg://")):
            return False
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        if "-pooler." in host:
            return True
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k.lower() == "pgbouncer" and v.strip().lower() in ("true", "1", "yes"):
                return True
        return False

    @property
    def database_connect_args(self) -> dict:
        raw_url = (self.postgres_url or self.database_url).strip()
        if not raw_url.startswith(("postgres://", "postgresql://", "postgresql+asyncpg://")):
            return {}
        parts = urlsplit(raw_url)
        host = (parts.hostname or "").lower()
        args: dict = {}

        sslmode_val: str | None = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            key = k.lower()
            if key == "sslmode":
                sslmode_val = v.strip().lower()
            elif key == "connect_timeout":
                try:
                    args["timeout"] = float(v)
                except ValueError:
                    pass

        if sslmode_val == "disable":
            args["ssl"] = False
        elif sslmode_val in ("require", "prefer", "allow", "verify-ca", "verify-full"):
            args["ssl"] = sslmode_val
        elif host.endswith(".neon.tech"):
            args["ssl"] = "require"

        if self.is_pooler_database:
            # Neon -pooler uses PgBouncer transaction pooling, which requires disabling
            # both asyncpg's and SQLAlchemy's named prepared statement caches.
            args["statement_cache_size"] = 0
            args["prepared_statement_cache_size"] = 0

        return args


@lru_cache
def get_settings() -> Settings:
    return Settings()
