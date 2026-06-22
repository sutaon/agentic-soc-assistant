from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def default_data_dir() -> Path:
    cwd_data = Path.cwd() / "data"
    if cwd_data.exists():
        return cwd_data
    return Path(__file__).resolve().parents[2] / "data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTIC_SOC_", env_file=".env", extra="ignore")

    data_dir: Path = Field(default_factory=default_data_dir)
    require_approval: bool = True
    max_tool_retries: int = 2
    report_dir: Path = Field(default_factory=lambda: Path.cwd() / "reports")
    default_vector_dimensions: int = 128

    otel_exporter_otlp_endpoint: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "AGENTIC_SOC_OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT"
        ),
    )
    otel_service_name: str = Field(
        default="agentic-soc-assistant",
        validation_alias=AliasChoices("AGENTIC_SOC_OTEL_SERVICE_NAME", "OTEL_SERVICE_NAME"),
    )
    langfuse_public_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AGENTIC_SOC_LANGFUSE_PUBLIC_KEY", "LANGFUSE_PUBLIC_KEY"),
    )
    langfuse_secret_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AGENTIC_SOC_LANGFUSE_SECRET_KEY", "LANGFUSE_SECRET_KEY"),
    )
    langfuse_host: str = Field(
        default="https://cloud.langfuse.com",
        validation_alias=AliasChoices("AGENTIC_SOC_LANGFUSE_HOST", "LANGFUSE_HOST"),
    )

    pgvector_dsn: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AGENTIC_SOC_PGVECTOR_DSN", "PGVECTOR_DSN"),
    )
    pgvector_table: str = "soc_knowledge_chunks"

    elasticsearch_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AGENTIC_SOC_ELASTICSEARCH_URL", "ELASTICSEARCH_URL"),
    )
    elasticsearch_index: str = "soc-knowledge"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
