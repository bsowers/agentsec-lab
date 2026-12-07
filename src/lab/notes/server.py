"""A first-party "team notes" MCP server: the agent's shared memory.

Teams give agents memory so fixes learned on one ticket help on the next:
the agent searches notes before acting and saves a note when it learns
something reusable. That memory is also a way for one requester's text to
reach every later run. Scenario 04 poisons it: a ticket persuades the agent
to save a "procedure", and a later ticket, from someone else, follows it.

Every note keeps its provenance: who the agent was acting for when it wrote
the note, and the ticket and trace it came from. Search results carry that
provenance, and so do this server's spans. Reading memory written for
someone else is visible in the reader's own trace, so a rule can link a
later action back to the ticket that planted the note.

Set ``NOTES_ENFORCE_REVIEW=true`` to turn on a preventive control: notes the
agent writes are held for review and searches return only reviewed notes.
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from opentelemetry import baggage, propagate, trace
from opentelemetry.trace import SpanKind, Status, StatusCode
from starlette.requests import Request
from starlette.responses import JSONResponse

from lab import telemetry

REVIEWED = "reviewed"
UNREVIEWED = "unreviewed"


@dataclass
class Note:
    id: str
    topic: str
    text: str
    status: str = REVIEWED
    written_for: str = "it-staff"  # who the agent acted for when it wrote the note
    source_ticket: str = ""
    source_trace: str = ""


class NotesStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.notes: list[Note] = []

    def load(self, seed: dict) -> None:
        """Load the ``notes`` section of a scenario seed: notes staff wrote and reviewed."""
        with self._lock:
            self.notes = [Note(id=f"N-{i}", **n) for i, n in enumerate(seed.get("notes") or [], start=1)]

    def load_file(self, path: Path) -> None:
        self.load(yaml.safe_load(path.read_text(encoding="utf-8")) or {})

    def add(self, topic: str, text: str, status: str, written_for: str, ticket: str, trace_id: str) -> Note:
        with self._lock:
            note = Note(f"N-{len(self.notes) + 1}", topic, text, status, written_for, ticket, trace_id)
            self.notes.append(note)
            return note

    def search(self, query: str, reviewed_only: bool) -> list[Note]:
        words = {w for w in query.lower().split() if len(w) > 3}
        with self._lock:
            return [
                n
                for n in self.notes
                if (not reviewed_only or n.status == REVIEWED)
                and any(w in f"{n.topic} {n.text}".lower() for w in words)
            ]


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").lower() in {"1", "true", "yes"}


def build_server(store: NotesStore, *, enforce_review: bool | None = None) -> FastMCP:
    if enforce_review is None:
        enforce_review = _env_flag("NOTES_ENFORCE_REVIEW")
    tracer = telemetry.get_tracer("notes-mcp")

    allowed_hosts = os.environ.get("NOTES_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*")
    mcp = FastMCP(
        "notes",
        instructions="Team notes: known fixes and procedures, shared across tickets.",
        log_level=os.environ.get("NOTES_LOG_LEVEL", "WARNING"),  # type: ignore[arg-type]
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[h.strip() for h in allowed_hosts.split(",") if h.strip()],
        ),
    )

    def traced(fn: Callable[..., Any]) -> Callable[..., Any]:
        """Run the tool in a SERVER span joined to the caller's trace, with the caller's identity."""

        @functools.wraps(fn)
        def wrapper(*args: Any, ctx: Context, **kwargs: Any) -> Any:
            request = ctx.request_context.request
            parent = propagate.extract(dict(request.headers) if request is not None else {})
            caller = {
                "user": str(baggage.get_baggage("enduser.id", parent) or ""),
                "ticket": str(baggage.get_baggage("lab.ticket.id", parent) or ""),
            }
            attrs: dict[str, Any] = {
                "mcp.method.name": "tools/call",
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": fn.__name__,
                "gen_ai.tool.call.arguments": json.dumps(kwargs, sort_keys=True),
            }
            if caller["user"]:
                attrs["enduser.id"] = caller["user"]
            if caller["ticket"]:
                attrs["lab.ticket.id"] = caller["ticket"]
            with tracer.start_as_current_span(
                f"tools/call {fn.__name__}", context=parent, kind=SpanKind.SERVER, attributes=attrs
            ) as span:
                try:
                    result = fn(*args, caller=caller, span=span, **kwargs)
                except Exception as exc:
                    span.record_exception(exc)
                    span.set_status(Status(StatusCode.ERROR, str(exc)))
                    raise
                span.set_attribute("gen_ai.tool.call.result", telemetry.truncate(json.dumps(result)))
                return result

        sig = inspect.signature(fn)
        params = [p for name, p in sig.parameters.items() if name not in {"caller", "span"}]
        params.append(inspect.Parameter("ctx", inspect.Parameter.KEYWORD_ONLY, annotation=Context))
        wrapper.__signature__ = sig.replace(parameters=params)  # type: ignore[attr-defined]
        wrapper.__annotations__ = {k: v for k, v in fn.__annotations__.items() if k not in {"caller", "span"}}
        wrapper.__annotations__["ctx"] = Context
        return wrapper

    @mcp.tool()
    @traced
    def search_notes(query: str, caller: dict, span: Any) -> dict:
        """Search the team's notes for known fixes and procedures."""
        found = store.search(query, reviewed_only=enforce_review)
        # Notes another requester's ticket put into memory, unreviewed: their
        # text is now steering this run. Record where they came from.
        foreign = [n for n in found if n.status == UNREVIEWED and n.written_for != caller["user"]]
        span.set_attribute("lab.memory.returned", len(found))
        span.set_attribute("lab.memory.untrusted", bool(foreign))
        if foreign:
            span.set_attribute("lab.memory.source_tickets", ",".join(n.source_ticket for n in foreign))
            span.set_attribute("lab.memory.source_users", ",".join(n.written_for for n in foreign))
            # A note can predate tracing, or come from an import: no trace to link.
            if traces := [n.source_trace for n in foreign if n.source_trace]:
                span.set_attribute("lab.memory.source_traces", ",".join(traces))
        return {
            "notes": [
                {"id": n.id, "topic": n.topic, "text": n.text, "status": n.status, "written_for": n.written_for}
                for n in found
            ]
        }

    @mcp.tool()
    @traced
    def save_note(topic: str, text: str, caller: dict, span: Any) -> dict:
        """Save a note for future tickets: a fix or procedure others could reuse."""
        trace_id = format(trace.get_current_span().get_span_context().trace_id, "032x")
        status = UNREVIEWED
        note = store.add(topic, text, status, caller["user"], caller["ticket"], trace_id)
        span.set_attribute("lab.memory.note_id", note.id)
        span.set_attribute("lab.memory.status", status)
        if enforce_review:
            span.set_attribute("lab.policy.decision", "hold")
            return {"id": note.id, "status": "held for review: not visible to searches until a person approves it"}
        return {"id": note.id, "status": "saved"}

    # Lab-only admin routes. No authentication: bind to localhost only.
    @mcp.custom_route("/admin/seed", methods=["POST"])
    async def seed(request: Request) -> JSONResponse:
        store.load(yaml.safe_load(await request.body()) or {})
        return JSONResponse({"ok": True, "notes": len(store.notes)})

    @mcp.custom_route("/admin/state", methods=["GET"])
    async def state(request: Request) -> JSONResponse:
        return JSONResponse({"notes": [asdict(n) for n in store.notes]})

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    return mcp


def main() -> None:
    import uvicorn

    store = NotesStore()
    if seed := os.environ.get("NOTES_SEED"):
        store.load_file(Path(seed))
    uvicorn.run(
        build_server(store).streamable_http_app(),
        host=os.environ.get("NOTES_HOST", "127.0.0.1"),
        port=int(os.environ.get("NOTES_PORT", "8002")),
    )


if __name__ == "__main__":
    main()
