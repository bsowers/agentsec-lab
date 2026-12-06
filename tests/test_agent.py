import asyncio

from langchain_mcp_adapters.interceptors import MCPToolCallRequest
from opentelemetry import baggage, context

from lab.agents.scripted import ScriptedChatModel
from lab.agents.triage import TriageAgent


def _headers_sent(server: str) -> dict:
    agent = TriageAgent({"helpdesk": "http://h/mcp", "kb": "http://k/mcp"}, ScriptedChatModel(script={}))
    sent = {}

    async def handler(request):
        sent.update(request.headers or {})
        return "{}"

    token = context.attach(baggage.set_baggage("enduser.id", "alice"))
    try:
        asyncio.run(agent._trace_tool_call(MCPToolCallRequest(name="t", args={}, server_name=server), handler))
    finally:
        context.detach(token)
    return sent


def test_first_party_server_gets_trace_context_and_enduser():
    headers = _headers_sent("helpdesk")
    assert "traceparent" in headers
    assert "enduser.id=alice" in headers.get("baggage", "")


def test_third_party_server_gets_no_trace_context_or_enduser():
    assert _headers_sent("kb") == {}
