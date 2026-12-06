"""OpenTelemetry setup shared by every lab component.

Each component gets its own TracerProvider (not the global one) so that the
MCP server and the agent keep distinct ``service.name`` values even when the
demo runs them in a single process.

Attribute names follow the OpenTelemetry GenAI and MCP semantic conventions
where they exist (``gen_ai.*``, ``mcp.*``, ``enduser.id``). Attributes the
conventions don't cover use the ``lab.*`` prefix.

Which component sets an attribute matters for detection, so it is recorded
here once:

* ``enduser.id`` (the principal the agent acts for) is set by deterministic
  orchestration code from the ticket record, never by the model. Detections
  can trust it as much as they trust the orchestrator.
* ``gen_ai.tool.call.arguments`` is chosen by the model. Treat it as
  attacker-influenced whenever the model has read untrusted content.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Sequence
from pathlib import Path

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)

# Longest string we put in a span attribute. Tool results can be large and
# span attributes end up in log stores, so cap them.
MAX_ATTR_LEN = 4096

_providers: list[TracerProvider] = []
_extra_exporters: list[SpanExporter] = []


def truncate(value: str, limit: int = MAX_ATTR_LEN) -> str:
    return value if len(value) <= limit else value[:limit] + "...[truncated]"


def add_exporter(exporter: SpanExporter) -> None:
    """Register an exporter for tracers created after this call (tests, demo)."""
    _extra_exporters.append(exporter)


def reset_exporters() -> None:
    _extra_exporters.clear()


def get_tracer(service_name: str) -> trace.Tracer:
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    if trace_file := os.environ.get("LAB_TRACE_FILE"):
        provider.add_span_processor(SimpleSpanProcessor(JsonlSpanExporter(Path(trace_file))))
    for exporter in _extra_exporters:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    _providers.append(provider)
    return provider.get_tracer("agentsec-lab")


def flush() -> None:
    for provider in _providers:
        provider.force_flush()


def shutdown() -> None:
    """Flush and shut down every provider, and forget them and any extra exporters.

    For in-process runs that build fresh servers and agents each time, so
    providers (and OTLP export threads) don't pile up across runs.
    """
    for provider in _providers:
        provider.shutdown()
    _providers.clear()
    _extra_exporters.clear()


def _otlp_value(value: object) -> dict:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_otlp_value(v) for v in value]}}
    return {"stringValue": str(value)}


def span_to_otlp_json(span: ReadableSpan) -> dict:
    """Encode one span in the OTLP/JSON shape the Collector's file exporter writes."""
    ctx = span.context
    parent = span.parent
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": k, "value": _otlp_value(v)} for k, v in span.resource.attributes.items()]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": span.instrumentation_scope.name if span.instrumentation_scope else ""},
                        "spans": [
                            {
                                "traceId": f"{ctx.trace_id:032x}",
                                "spanId": f"{ctx.span_id:016x}",
                                "parentSpanId": f"{parent.span_id:016x}" if parent else "",
                                "name": span.name,
                                "kind": span.kind.value + 1,  # OTLP enum is offset by one
                                "startTimeUnixNano": str(span.start_time),
                                "endTimeUnixNano": str(span.end_time),
                                "attributes": [
                                    {"key": k, "value": _otlp_value(v)} for k, v in (span.attributes or {}).items()
                                ],
                                "status": {"code": span.status.status_code.value},
                            }
                        ],
                    }
                ],
            }
        ]
    }


class JsonlSpanExporter(SpanExporter):
    """Append spans as OTLP/JSON lines, for running without a Collector."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            for span in spans:
                f.write(json.dumps(span_to_otlp_json(span)) + "\n")
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        pass
