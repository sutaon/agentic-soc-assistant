from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def default_data_dir() -> Path:
    return Path(__file__).resolve().parent / "data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTIC_SOC_", env_file=".env", extra="ignore")

    data_dir: Path = Field(default_factory=default_data_dir)
    threat_intel_path: Path | None = None
    threat_intel_max_age_days: int = Field(default=14, ge=1, le=365)
    require_approval: bool = True
    max_tool_retries: int = Field(default=2, ge=0, le=10)
    report_dir: Path = Field(default_factory=lambda: Path.cwd() / "reports")
    default_vector_dimensions: int = 128
    retrieval_min_score: float = Field(default=0.10, ge=0.0, le=1.0)
    retrieval_relative_threshold: float = Field(default=0.35, ge=0.0, le=1.0)

    reasoning_backend: Literal["rules", "openai-compatible"] = "rules"
    llm_base_url: str = "http://localhost:11434/v1"
    llm_model: str = "local-model"
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)

    api_key: SecretStr | None = None
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65_535)
    observation_buffer_size: int = Field(default=1_000, ge=1, le=100_000)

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
    pgvector_table: str = Field(
        default="soc_knowledge_chunks",
        validation_alias=AliasChoices("AGENTIC_SOC_PGVECTOR_TABLE", "PGVECTOR_TABLE"),
    )

    elasticsearch_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AGENTIC_SOC_ELASTICSEARCH_URL", "ELASTICSEARCH_URL"),
    )
    elasticsearch_index: str = Field(
        default="soc-knowledge",
        validation_alias=AliasChoices(
            "AGENTIC_SOC_ELASTICSEARCH_INDEX", "ELASTICSEARCH_INDEX"
        ),
    )

    @field_validator("threat_intel_path", mode="before")
    @classmethod
    def empty_threat_intel_path_uses_default(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
