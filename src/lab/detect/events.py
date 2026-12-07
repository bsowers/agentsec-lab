"""Turn OTLP/JSON trace exports into flat events for detection.

Reads the files the OpenTelemetry Collector's ``file`` exporter writes (one
``ExportTraceServiceRequest`` JSON object per line) and the lab's own
``JsonlSpanExporter`` output, which uses the same shape.

Each span becomes one event: a flat dict of dotted field names. Two kinds of
field are derived to make rules short:

* ``tool.args.<name>`` and ``tool.result.<name>`` from the JSON in
  ``gen_ai.tool.call.arguments`` and ``gen_ai.tool.call.result``.
* ``trace.<attr>`` copied from the trace's ``invoke_agent`` span, so every
  event knows which agent run, ticket and end user it belongs to.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

Event = dict[str, Any]

_KINDS = {0: "UNSPECIFIED", 1: "INTERNAL", 2: "SERVER", 3: "CLIENT", 4: "PRODUCER", 5: "CONSUMER"}


def _value(v: dict) -> Any:
    if "stringValue" in v:
        return v["stringValue"]
    if "boolValue" in v:
        return v["boolValue"]
    if "intValue" in v:
        return int(v["intValue"])
    if "doubleValue" in v:
        return v["doubleValue"]
    if "arrayValue" in v:
        return [_value(x) for x in v["arrayValue"].get("values", [])]
    if "kvlistValue" in v:
        return {kv["key"]: _value(kv["value"]) for kv in v["kvlistValue"].get("values", [])}
    return None


def _attrs(items: Iterable[dict]) -> dict[str, Any]:
    return {kv["key"]: _value(kv.get("value", {})) for kv in items}


def _flatten_json(prefix: str, raw: Any) -> dict[str, Any]:
    if not isinstance(raw, str):
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {f"{prefix}.{k}": v for k, v in data.items() if not isinstance(v, (dict, list))}


def events_from_otlp(doc: dict) -> Iterator[Event]:
    for rs in doc.get("resourceSpans", []):
        resource = _attrs(rs.get("resource", {}).get("attributes", []))
        for ss in rs.get("scopeSpans", []):
            for span in ss.get("spans", []):
                attrs = _attrs(span.get("attributes", []))
                event: Event = {
                    "trace_id": span.get("traceId", ""),
                    "span_id": span.get("spanId", ""),
                    "parent_span_id": span.get("parentSpanId", ""),
                    "name": span.get("name", ""),
                    "kind": _KINDS.get(span.get("kind", 0), "UNSPECIFIED"),
                    "start": int(span.get("startTimeUnixNano", 0)),
                    "service.name": resource.get("service.name", ""),
                    "status": {0: "UNSET", 1: "OK", 2: "ERROR"}.get(span.get("status", {}).get("code", 0), "UNSET"),
                    **attrs,
                }
                event.update(_flatten_json("tool.args", attrs.get("gen_ai.tool.call.arguments")))
                event.update(_flatten_json("tool.result", attrs.get("gen_ai.tool.call.result")))
                yield event


def load_events(path: Path) -> list[Event]:
    events: list[Event] = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                events.extend(events_from_otlp(json.loads(line)))
    return add_trace_context(events)


def add_trace_context(events: list[Event]) -> list[Event]:
    """Copy the agent-run span's attributes onto every event in its trace."""
    # The first agent run in a trace is the one the orchestrator started. A
    # delegate agent's run (scenario 05) joins the same trace later and must
    # not replace it: the requester is whoever the first run acted for.
    roots: dict[str, Event] = {}
    for e in sorted(events, key=lambda e: e["start"]):
        if e.get("gen_ai.operation.name") == "invoke_agent":
            roots.setdefault(e["trace_id"], e)
    for e in events:
        root = roots.get(e["trace_id"])
        if root:
            for key in ("gen_ai.agent.name", "enduser.id", "lab.ticket.id"):
                if key in root:
                    e[f"trace.{key}"] = root[key]
    return events


def group_by_trace(events: list[Event]) -> dict[str, list[Event]]:
    traces: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        traces[e["trace_id"]].append(e)
    for spans in traces.values():
        spans.sort(key=lambda e: e["start"])
    return traces
