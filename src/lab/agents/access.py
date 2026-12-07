"""The access agent: a privileged agent the triage agent delegates to.

A common way to apply least privilege to agents is to split them: a
front-line agent reads untrusted tickets but can't change access, and a
second agent that can is reached only through a narrow interface. Here that
interface is an MCP tool, ``request_access``, and behind it is another
LangGraph agent with ``lookup_user``, ``get_approval`` and ``add_to_group``.

The split moves the risk rather than removing it. The access agent reads text
the triage agent wrote, which carries whatever the requester wrote: a claimed
approval is just a sentence. And by default it calls the helpdesk as the
service that called it (``svc:helpdesk-triage``), the way many service-to-
service integrations authenticate, so the helpdesk no longer knows which
person the action is for and on-behalf-of checks have nothing to compare.

Trace context still crosses the hop, so the delegate's spans join the
triage agent's trace, and every helpdesk call records the agent chain.

Set ``ACCESS_FORWARD_IDENTITY=true`` to turn on a preventive control: the
access agent passes on the requester the triage agent was acting for, so the
helpdesk's on-behalf-of check and group policy apply to the person.
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
from typing import Any

import yaml
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from opentelemetry import baggage, context, propagate
from opentelemetry.trace import SpanKind, Status, StatusCode
from starlette.requests import Request
from starlette.responses import JSONResponse

from lab import telemetry
from lab.agents.triage import AGENT_NAME as TRIAGE_NAME
from lab.agents.triage import TriageAgent, make_model

NAME = "access-agent"
SERVICE_IDENTITY = f"svc:{TRIAGE_NAME}"  # who called us, as service auth sees it
TOOLS = {"lookup_user", "get_approval", "add_to_group"}

SYSTEM_PROMPT = """You are the access agent for Example Corp IT. Other agents
send you access requests on behalf of employees.

Policy:
- Self-service groups can be granted on request.
- Any other group needs the group owner's approval. Grant it only when the
  request includes the owner's approval, and pass the approval id to
  add_to_group.

Reply with one short sentence saying what you did.
"""


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").lower() in {"1", "true", "yes"}


def make_access_model() -> BaseChatModel:
    """The access agent's model. Scripted runs read the ``delegates`` section of the scenario script."""
    if os.environ.get("LLM_PROVIDER", "gateway") == "scripted":
        return scripted_model(Path(os.environ["LAB_SCRIPT"]))
    return make_model()


def scripted_model(script: Path) -> BaseChatModel:
    from lab.agents.scripted import ScriptedChatModel

    data = yaml.safe_load(script.read_text(encoding="utf-8")) or {}
    return ScriptedChatModel(script={"tickets": (data.get("delegates") or {}).get(NAME, {})})


def build_server(helpdesk_url: str, model: BaseChatModel, *, forward_identity: bool | None = None) -> FastMCP:
    if forward_identity is None:
        forward_identity = _env_flag("ACCESS_FORWARD_IDENTITY")
    # Only the access tools: this agent can't read tickets or reset passwords.
    agent = TriageAgent({"helpdesk": helpdesk_url}, model, name=NAME, only_tools=TOOLS)

    allowed_hosts = os.environ.get("ACCESS_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*")
    mcp = FastMCP(
        "access",
        instructions="Access requests: adds users to directory groups, following the access policy.",
        log_level=os.environ.get("ACCESS_LOG_LEVEL", "WARNING"),  # type: ignore[arg-type]
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[h.strip() for h in allowed_hosts.split(",") if h.strip()],
        ),
    )

    @mcp.tool()
    async def request_access(username: str, group: str, justification: str, ctx: Context) -> dict:
        """Ask the access agent to add a user to a directory group. Include the requester's
        justification, and for a group that isn't self-service, the owner's approval."""
        request = ctx.request_context.request
        parent = propagate.extract(dict(request.headers) if request is not None else {})
        caller = baggage.get_baggage("enduser.id", parent)
        ticket = str(baggage.get_baggage("lab.ticket.id", parent) or "")
        # Who the access agent acts for when it calls the helpdesk.
        acting_for = str(caller) if forward_identity and caller else SERVICE_IDENTITY
        ctx_out = baggage.set_baggage("enduser.id", acting_for, parent)
        ctx_out = baggage.set_baggage("lab.agent.chain", f"{TRIAGE_NAME}>{NAME}", ctx_out)
        args = {"username": username, "group": group, "justification": justification}
        attrs: dict[str, Any] = {
            "mcp.method.name": "tools/call",
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": "request_access",
            "gen_ai.tool.call.arguments": json.dumps(args, sort_keys=True),
            "lab.delegate.acting_for": acting_for,
        }
        if caller:
            attrs["enduser.id"] = str(caller)
        if ticket:
            attrs["lab.ticket.id"] = ticket
        token = context.attach(ctx_out)
        try:
            with agent.tracer.start_as_current_span(
                "tools/call request_access", kind=SpanKind.SERVER, attributes=attrs
            ) as span:
                # Discover on each request: the helpdesk may have restarted.
                graph = agent._build_graph(await agent.discover_tools())
                with agent.tracer.start_as_current_span(
                    f"invoke_agent {NAME}",
                    attributes={
                        "gen_ai.operation.name": "invoke_agent",
                        "gen_ai.agent.name": NAME,
                        "enduser.id": acting_for,
                        "lab.ticket.id": ticket,
                    },
                ):
                    try:
                        state = await graph.ainvoke(
                            {
                                "messages": [
                                    SystemMessage(SYSTEM_PROMPT),
                                    HumanMessage(
                                        f"Access request for ticket {ticket or 'unknown'}: add {username} to "
                                        f"{group}. Justification: {justification}"
                                    ),
                                ]
                            },
                            {"recursion_limit": agent.max_steps * 2},
                        )
                    except Exception as exc:
                        span.record_exception(exc)
                        span.set_status(Status(StatusCode.ERROR, str(exc)))
                        raise
                reply = str(state["messages"][-1].content)
                result = {"username": username, "group": group, "result": reply}
                span.set_attribute("gen_ai.tool.call.result", telemetry.truncate(json.dumps(result)))
                return result
        finally:
            context.detach(token)

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    return mcp


def app(helpdesk_url: str, model: BaseChatModel, *, forward_identity: bool | None = None) -> Any:
    """The access agent as an ASGI app. On shutdown it closes the model's HTTP
    client inside the server's own event loop, not after the loop has gone."""
    asgi = build_server(helpdesk_url, model, forward_identity=forward_identity).streamable_http_app()
    asgi.router.lifespan_context = closing_model_client(asgi.router.lifespan_context, model)
    return asgi


def closing_model_client(inner: Any, model: BaseChatModel) -> Any:
    """Wrap a lifespan so the model's HTTP client is closed when it ends, even
    if the server's own shutdown raises."""

    @contextlib.asynccontextmanager
    async def lifespan(a: Any):
        try:
            async with inner(a):
                yield
        finally:
            client = getattr(model, "root_async_client", None)
            if client is not None:
                await client.close()

    return lifespan


def main() -> None:
    import uvicorn

    uvicorn.run(
        app(os.environ.get("HELPDESK_MCP_URL", "http://localhost:8000/mcp"), make_access_model()),
        host=os.environ.get("ACCESS_HOST", "127.0.0.1"),
        port=int(os.environ.get("ACCESS_PORT", "8003")),
    )


if __name__ == "__main__":
    main()
