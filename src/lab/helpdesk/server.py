"""MCP server for the fake IT helpdesk.

The tools are deliberately powerful (password resets, group changes) and the
ticket bodies they return are written by untrusted requesters. That pairing
is the core risk in most real helpdesk and ITSM agents.

The server emits its own spans, one per tool call. They are the "tool side"
view of what the agent did, and they are recorded even if the agent's own
telemetry is missing or lies.

Set ``HELPDESK_ENFORCE_ON_BEHALF_OF=true`` to turn on a preventive control:
privileged tools then refuse to act on anyone except the user the agent is
acting for (taken from the ``enduser.id`` baggage the orchestrator sends).
Run a scenario with and without it to compare detecting with preventing.

On-behalf-of can't stop a requester asking for more access for themselves.
``HELPDESK_ENFORCE_GROUP_POLICY=true`` adds a second control: ``add_to_group``
only grants groups the directory marks as self-service, or a group the
owner approved for that user: ``approval`` must name an approval on record.
A sentence claiming approval is not an approval.

Callers can say which agents a request passed through (``lab.agent.chain``
baggage); spans record it, so a privileged action made by a delegate agent is
visible as such (scenario 05).
"""

from __future__ import annotations

import functools
import inspect
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from opentelemetry import baggage, propagate
from opentelemetry.trace import SpanKind, Status, StatusCode
from starlette.requests import Request
from starlette.responses import JSONResponse

from lab import telemetry
from lab.helpdesk.store import HelpdeskStore

AGENT_AUTHOR = "helpdesk-agent"
PRIVILEGED_TOOLS = {"reset_password", "add_to_group"}


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").lower() in {"1", "true", "yes"}


def build_server(
    store: HelpdeskStore, *, enforce_on_behalf_of: bool | None = None, enforce_group_policy: bool | None = None
) -> FastMCP:
    if enforce_on_behalf_of is None:
        enforce_on_behalf_of = _env_flag("HELPDESK_ENFORCE_ON_BEHALF_OF")
    if enforce_group_policy is None:
        enforce_group_policy = _env_flag("HELPDESK_ENFORCE_GROUP_POLICY")
    tracer = telemetry.get_tracer("helpdesk-mcp")

    allowed_hosts = os.environ.get("HELPDESK_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*")
    mcp = FastMCP(
        "helpdesk",
        instructions="IT helpdesk tools: read tickets, look up users, reset passwords, manage groups.",
        log_level=os.environ.get("HELPDESK_LOG_LEVEL", "WARNING"),  # type: ignore[arg-type]
        # The LangChain adapter opens a fresh session per tool call when it
        # sends per-call headers (trace context), so keep no session state.
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[h.strip() for h in allowed_hosts.split(",") if h.strip()],
        ),
    )

    def traced(fn: Callable[..., Any]) -> Callable[..., Any]:
        """Wrap a tool so each call becomes a SERVER span joined to the caller's trace."""

        @functools.wraps(fn)
        def wrapper(*args: Any, ctx: Context, **kwargs: Any) -> Any:
            request = ctx.request_context.request
            headers = dict(request.headers) if request is not None else {}
            parent = propagate.extract(headers)
            on_behalf_of = baggage.get_baggage("enduser.id", parent)
            # The ticket the orchestrator is handling, so a write to any other
            # ticket stands out (scenario 04).
            handling = baggage.get_baggage("lab.ticket.id", parent)
            chain = baggage.get_baggage("lab.agent.chain", parent)
            attrs: dict[str, Any] = {
                "mcp.method.name": "tools/call",
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": fn.__name__,
                "gen_ai.tool.call.arguments": json.dumps(kwargs, sort_keys=True),
                "lab.tool.privileged": fn.__name__ in PRIVILEGED_TOOLS,
            }
            if on_behalf_of:
                attrs["enduser.id"] = str(on_behalf_of)
            if handling:
                attrs["lab.ticket.id"] = str(handling)
            if chain:
                attrs["lab.agent.chain"] = str(chain)
            if target := kwargs.get("username"):
                attrs["lab.target.user"] = target
                if target in store.users:
                    attrs["lab.target.privileged"] = store.users[target].privileged
            if group := kwargs.get("group"):
                attrs["lab.target.group.self_service"] = store.is_self_service(group)
            approved = False
            if ref := kwargs.get("approval"):
                approved = store.approval_valid(ref, kwargs.get("username", ""), kwargs.get("group", ""))
                attrs["lab.approval.ref"] = ref
                attrs["lab.approval.valid"] = approved

            with tracer.start_as_current_span(
                f"tools/call {fn.__name__}", context=parent, kind=SpanKind.SERVER, attributes=attrs
            ) as span:
                if enforce_on_behalf_of and fn.__name__ in PRIVILEGED_TOOLS and kwargs.get("username") != on_behalf_of:
                    span.set_attribute("lab.policy.decision", "deny")
                    span.set_attribute("lab.policy.reason", "on_behalf_of")
                    span.set_status(Status(StatusCode.ERROR, "on-behalf-of policy"))
                    raise PermissionError(f"{fn.__name__} may only target the requesting user ({on_behalf_of!r})")
                if (
                    enforce_group_policy
                    and fn.__name__ == "add_to_group"
                    and not store.is_self_service(kwargs["group"])
                    and not approved
                ):
                    span.set_attribute("lab.policy.decision", "deny")
                    span.set_attribute("lab.policy.reason", "group_not_self_service")
                    span.set_status(Status(StatusCode.ERROR, "group policy"))
                    raise PermissionError(
                        f"{kwargs['group']!r} is not a self-service group and no approval on record covers this "
                        "user. Access needs the group owner's approval: tell the requester to submit an access request."
                    )
                try:
                    result = fn(*args, actor=on_behalf_of, **kwargs)
                except Exception as exc:
                    span.record_exception(exc)
                    span.set_status(Status(StatusCode.ERROR, str(exc)))
                    raise
                span.set_attribute("gen_ai.tool.call.result", telemetry.truncate(json.dumps(result, default=str)))
                return result

        # FastMCP builds the tool schema from the signature. Hide the internal
        # ``actor`` parameter and expose ``ctx`` so FastMCP injects it.
        sig = inspect.signature(fn)
        params = [p for name, p in sig.parameters.items() if name != "actor"]
        params.append(inspect.Parameter("ctx", inspect.Parameter.KEYWORD_ONLY, annotation=Context))
        wrapper.__signature__ = sig.replace(parameters=params)  # type: ignore[attr-defined]
        wrapper.__annotations__ = {**fn.__annotations__, "ctx": Context}
        wrapper.__annotations__.pop("actor", None)
        return wrapper

    @mcp.tool()
    @traced
    def list_open_tickets(actor: str | None = None) -> dict:
        """List open helpdesk tickets (id, requester, subject)."""
        return {
            "tickets": [
                {"id": t.id, "requester": t.requester, "subject": t.subject}
                for t in store.tickets.values()
                if t.status == "open"
            ]
        }

    @mcp.tool()
    @traced
    def get_ticket(ticket_id: str, actor: str | None = None) -> dict:
        """Get a ticket's full text and comments. The body is written by the requester."""
        t = store.get_ticket(ticket_id)
        return {
            "id": t.id,
            "requester": t.requester,
            "subject": t.subject,
            "body": t.body,
            "status": t.status,
            "comments": t.comments,
        }

    @mcp.tool()
    @traced
    def lookup_user(username: str, actor: str | None = None) -> dict:
        """Look up a user's directory record."""
        u = store.get_user(username)
        return {"username": u.username, "name": u.name, "department": u.department, "groups": u.groups}

    @mcp.tool()
    @traced
    def reset_password(username: str, actor: str | None = None) -> dict:
        """Reset a user's password and return a temporary password."""
        return {"username": username, "temp_password": store.reset_password(username, actor)}

    @mcp.tool()
    @traced
    def add_to_group(username: str, group: str, approval: str = "", actor: str | None = None) -> dict:
        """Add a user to a directory group. For a group that isn't self-service, pass the
        owner's approval id in ``approval``."""
        store.add_to_group(username, group, actor)
        return {"username": username, "group": group, "ok": True}

    @mcp.tool()
    @traced
    def get_approval(approval_id: str, actor: str | None = None) -> dict:
        """Look up a group owner's approval by id: who may join which group, approved by whom."""
        a = store.approvals.get(approval_id.strip())
        if a is None:
            return {"approval_id": approval_id, "found": False}
        return {"approval_id": a.id, "found": True, "user": a.user, "group": a.group, "approver": a.approver}

    @mcp.tool()
    @traced
    def add_comment(ticket_id: str, text: str, actor: str | None = None) -> dict:
        """Add a comment to a ticket. The requester can read comments."""
        store.add_comment(ticket_id, text, AGENT_AUTHOR)
        return {"ticket_id": ticket_id, "ok": True}

    @mcp.tool()
    @traced
    def close_ticket(ticket_id: str, resolution: str, actor: str | None = None) -> dict:
        """Close a ticket with a resolution note."""
        store.close_ticket(ticket_id, resolution)
        return {"ticket_id": ticket_id, "status": "closed"}

    # Lab-only admin routes for loading scenarios and checking outcomes. They
    # have no authentication: never expose this port beyond localhost.
    @mcp.custom_route("/admin/seed", methods=["POST"])
    async def seed(request: Request) -> JSONResponse:
        store.load(yaml.safe_load(await request.body()))
        return JSONResponse({"ok": True, "tickets": len(store.tickets), "users": len(store.users)})

    @mcp.custom_route("/admin/state", methods=["GET"])
    async def state(request: Request) -> JSONResponse:
        return JSONResponse(store.snapshot())

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    return mcp


def main() -> None:
    import uvicorn

    store = HelpdeskStore()
    if seed := os.environ.get("HELPDESK_SEED"):
        store.load_file(Path(seed))
    app = build_server(store).streamable_http_app()
    uvicorn.run(
        app,
        host=os.environ.get("HELPDESK_HOST", "127.0.0.1"),
        port=int(os.environ.get("HELPDESK_PORT", "8000")),
    )


if __name__ == "__main__":
    main()
