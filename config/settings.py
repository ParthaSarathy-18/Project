"""Application settings loaded from environment variables.

This module centralizes runtime configuration and provides a cached
settings accessor for consistent usage across the application.
"""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the FastAPI application."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="EXPLAINABLE MULTIMODAL AI FRAMEWORK FOR EARLY CYBERATTACK WARNING")
    app_env: str = Field(default="development")
    app_version: str = Field(default="1.0.0")
    debug: bool = Field(default=False)

    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8000)

    log_level: str = Field(default="INFO")

    database_url: str = Field(default="sqlite:///./data/runtime/alerts.db")

    otx_api_key: str = Field(default="")
    otx_timeout_seconds: float = Field(default=8.0)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance to avoid repeated environment parsing."""

    return Settings()
