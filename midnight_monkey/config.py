from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Database
    database_url: str = "postgresql+asyncpg://mm:mm_dev_password@localhost:5432/midnight_monkey"

    # LLM
    anthropic_api_key: str = ""
    llm_model: str = "claude-haiku-4-5"
    llm_extraction_enabled: bool = True  # auto-disabled if no API key

    # GitHub
    github_token: str = ""

    # Enrichment
    otx_api_key: str = ""  # AlienVault OTX — required for mm enrich-otx

    # App
    secret_key: str = "change-me-in-production"
    environment: Literal["development", "staging", "production"] = "development"
    log_level: str = "INFO"
    public_base_url: str = "http://localhost:8000"

    # Paths — use /tmp in containers (non-root user can't write to /app)
    mitre_cache_dir: Path = Path("/tmp/.mitre_cache")
    config_dir: Path = PROJECT_ROOT / "config"

    # Rate limiting (Phase 1: in-process; Phase 2: Redis token bucket)
    default_rate_limit_per_min: int = 120

    @field_validator("llm_extraction_enabled", mode="before")
    @classmethod
    def auto_disable_llm(cls, v: bool, info) -> bool:  # noqa: ANN001
        # Will be evaluated after all fields are set via model_post_init
        return v

    def model_post_init(self, __context) -> None:  # noqa: ANN001
        if not self.anthropic_api_key:
            object.__setattr__(self, "llm_extraction_enabled", False)
        self.mitre_cache_dir.mkdir(parents=True, exist_ok=True)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
