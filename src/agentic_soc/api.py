from __future__ import annotations

import secrets
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, status

from .config import Settings
from .schemas import Alert, TriageReport
from .workflow import AgenticSOCSystem

try:
    PACKAGE_VERSION = version("agentic-soc-assistant")
except PackageNotFoundError:  # pragma: no cover - editable/source-only fallback
    PACKAGE_VERSION = "0.0.0+local"


def _api_key_value(settings: Settings) -> str | None:
    raw_value: Any = getattr(settings, "api_key", None)
    if raw_value is None:
        return None

    get_secret_value = getattr(raw_value, "get_secret_value", None)
    value = get_secret_value() if callable(get_secret_value) else raw_value
    normalized = str(value)
    return normalized or None


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings if settings is not None else Settings()
    app = FastAPI(
        title="Agentic SOC Assistant API",
        version=PACKAGE_VERSION,
    )
    app.state.settings = resolved_settings
    app.state.system = AgenticSOCSystem.create(resolved_settings)

    def require_api_key(
        provided_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    ) -> None:
        configured_key = _api_key_value(app.state.settings)
        if configured_key is None:
            return
        if provided_key is None or not secrets.compare_digest(provided_key, configured_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )

    @app.get("/health")
    def health() -> dict[str, Any]:
        snapshot = app.state.system.toolbox.threat_intel_snapshot
        threat_intel_age_days = (
            max(0.0, (datetime.now(UTC) - snapshot.fetched_at).total_seconds() / 86_400)
            if snapshot
            else None
        )
        return {
            "status": "ok",
            "service": "agentic-soc-assistant",
            "version": PACKAGE_VERSION,
            "reasoning_backend": resolved_settings.reasoning_backend,
            "threat_intel": {
                "source": snapshot.source_name if snapshot else None,
                "catalog_version": snapshot.catalog_version if snapshot else None,
                "record_count": len(snapshot.records) if snapshot else 0,
                "fetched_at": snapshot.fetched_at.isoformat() if snapshot else None,
                "age_days": round(threat_intel_age_days, 3)
                if threat_intel_age_days is not None
                else None,
                "stale": (
                    threat_intel_age_days > resolved_settings.threat_intel_max_age_days
                    if threat_intel_age_days is not None
                    else None
                ),
            },
        }

    @app.post(
        "/v1/triage",
        response_model=TriageReport,
        dependencies=[Depends(require_api_key)],
    )
    def triage(alert: Alert) -> TriageReport:
        return app.state.system.triage(alert)

    return app


app = create_app()
