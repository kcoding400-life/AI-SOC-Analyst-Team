"""Environment-driven settings. Never hardcode secrets; see .env.example."""
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- app ---
    environment: str = "development"
    jwt_secret: str = Field(..., description="Signing secret for JWT auth")
    jwt_algorithm: str = "HS256"
    jwt_expiry_minutes: int = 60

    # --- datastores ---
    database_url: str = "postgresql+asyncpg://soc:soc@postgres:5432/soc_platform"
    redis_url: str = "redis://redis:6379/0"
    qdrant_url: str = "http://qdrant:6333"

    # --- LLM ---
    gemini_api_key: str = Field(..., description="Google Gemini API key")
    gemini_model: str = "gemini-2.5-flash"

    # --- threat intel ---
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None

    # --- observability ---
    langsmith_api_key: str | None = None
    langsmith_project: str = "ai-soc-analyst-team"

    # --- rate limiting ---
    rate_limit_per_minute: int = 60


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
