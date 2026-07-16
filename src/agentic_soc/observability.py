from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from .config import Settings


@dataclass(slots=True)
class ObservationRuntime:
    tracer: Any | None = None
    langfuse_client: Any | None = None
    max_events: int = 1_000
    attributes: dict[str, deque[dict[str, Any]]] = field(default_factory=dict)

    @contextmanager
    def span(self, name: str, **attributes: Any) -> Iterator[None]:
        if self.tracer is None:
            yield
            return
        with self.tracer.start_as_current_span(
            name
        ) as span:  # pragma: no cover - optional dependency
            for key, value in attributes.items():
                span.set_attribute(key, value)
            yield

    def record(self, name: str, **payload: Any) -> None:
        self.attributes.setdefault(name, deque(maxlen=self.max_events)).append(payload)
        if self.langfuse_client is None:
            return
        try:  # pragma: no cover - optional dependency
            trace = self.langfuse_client.trace(name=name)
            trace.update(metadata=payload)
        except Exception:
            return


def build_observability(settings: Settings) -> ObservationRuntime:
    tracer = None
    if settings.otel_exporter_otlp_endpoint:
        try:
            from opentelemetry import trace
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
        except ImportError:  # pragma: no cover - optional dependency
            tracer = None
        else:
            provider = TracerProvider(
                resource=Resource.create({"service.name": settings.otel_service_name})
            )
            provider.add_span_processor(
                BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint))
            )
            trace.set_tracer_provider(provider)
            tracer = trace.get_tracer(settings.otel_service_name)

    langfuse_client = None
    if settings.langfuse_public_key and settings.langfuse_secret_key:
        try:  # pragma: no cover - optional dependency
            from langfuse import Langfuse

            langfuse_client = Langfuse(
                public_key=settings.langfuse_public_key,
                secret_key=settings.langfuse_secret_key,
                host=settings.langfuse_host,
            )
        except Exception:
            langfuse_client = None

    return ObservationRuntime(
        tracer=tracer,
        langfuse_client=langfuse_client,
        max_events=settings.observation_buffer_size,
    )
