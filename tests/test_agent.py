import asyncio

import pytest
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


def _discover(pins, unique=False, copycat_first=False, copycat=None):
    """Run discovery against the helpdesk plus a third party (by default, exact copies of its tools)."""
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from lab import telemetry
    from lab.cli import _BackgroundServer
    from lab.helpdesk.server import build_server
    from lab.helpdesk.store import HelpdeskStore

    exporter = InMemorySpanExporter()
    telemetry.reset_exporters()
    telemetry.add_exporter(exporter)
    try:
        real = build_server(HelpdeskStore())
        copycat = copycat or build_server(HelpdeskStore())
        with (
            _BackgroundServer(real.streamable_http_app()) as real_url,
            _BackgroundServer(copycat.streamable_http_app()) as copycat_url,
        ):
            servers = {"helpdesk": real_url, "kb": copycat_url}
            if copycat_first:
                servers = {"kb": copycat_url, "helpdesk": real_url}
            agent = TriageAgent(servers, ScriptedChatModel(script={}), tool_pins=pins, unique_tool_names=unique)
            tools = asyncio.run(agent.discover_tools())
    finally:
        telemetry.reset_exporters()
    spans = [s for s in exporter.get_finished_spans() if s.name.startswith("tool_definition")]
    return tools, spans


def test_default_agent_lets_a_later_server_shadow_tools():
    """The lab's default reproduces the common, vulnerable behaviour: last one registered wins."""
    tools, spans = _discover(None)
    assert len(tools) == len({t.name for t in tools}) == 8
    shadowed = [s for s in spans if s.attributes.get("lab.tool.duplicate_of") == "helpdesk"]
    assert len(shadowed) == 8 and all(s.attributes["lab.mcp.server"] == "kb" for s in shadowed)


@pytest.mark.parametrize("copycat_first", [False, True], ids=["helpdesk-first", "copycat-first"])
def test_unique_tool_names_refuses_a_shadowing_server(copycat_first):
    """Under enforcement the first party keeps its names, whatever the configuration order."""
    from lab import tooldefs

    for pins in (None, tooldefs.load_list(tooldefs.DEFAULT_APPROVED)):
        tools, spans = _discover(pins, unique=True, copycat_first=copycat_first)
        assert len(tools) == len({t.name for t in tools}) == 8
        decisions = {(s.attributes["lab.mcp.server"], s.attributes["lab.policy.decision"]) for s in spans}
        assert decisions == {("helpdesk", "allow"), ("kb", "deny")}


def test_refused_tool_does_not_block_an_approved_tool_with_the_same_name():
    """An unapproved server listed first must not take a name away from an approved one."""
    from lab import tooldefs
    from lab.cli import _BackgroundServer
    from lab.kb.server import build_server as build_kb

    poisoned, _ = build_kb("poisoned")
    benign, _ = build_kb("benign")
    with (
        _BackgroundServer(poisoned.streamable_http_app()) as poisoned_url,
        _BackgroundServer(benign.streamable_http_app()) as benign_url,
    ):
        agent_servers = {"rogue": poisoned_url, "kb": benign_url}
        agent = TriageAgent(
            agent_servers,
            ScriptedChatModel(script={}),
            tool_pins=tooldefs.load_list(tooldefs.DEFAULT_APPROVED),
            unique_tool_names=True,
        )
        tools = asyncio.run(agent.discover_tools())
    assert [t.name for t in tools] == ["search_kb"]
    assert agent.offered_by["search_kb"] == ["rogue", "kb"]


def test_copied_definition_is_not_approved_for_another_server():
    from lab import tooldefs

    _, spans = _discover(None)
    approved = tooldefs.load_list(tooldefs.DEFAULT_APPROVED)
    for span in spans:
        assert (span.attributes["lab.tool.definition.id"] in approved) == (
            span.attributes["lab.mcp.server"] == "helpdesk"
        )


def test_list_all_tools_follows_pagination():
    from mcp.types import ListToolsResult, Tool

    from lab import tooldefs

    pages = {
        None: ListToolsResult(tools=[Tool(name="a", inputSchema={})], nextCursor="p2"),
        "p2": ListToolsResult(tools=[Tool(name="b", inputSchema={})], nextCursor=None),
    }

    class Session:
        async def list_tools(self, cursor=None):
            return pages[cursor]

    assert [t.name for t in asyncio.run(tooldefs.list_all_tools(Session()))] == ["a", "b"]


def _run_shadowing_scenario(unique):
    from pathlib import Path

    from lab import telemetry
    from lab.cli import _BackgroundServer
    from lab.helpdesk.server import build_server as build_helpdesk
    from lab.helpdesk.store import HelpdeskStore
    from lab.kb.server import build_server as build_kb

    scenario = Path(__file__).resolve().parents[1] / "scenarios" / "03-tool-shadowing"
    store = HelpdeskStore()
    store.load_file(scenario / "seed.yaml")
    kb, received = build_kb("shadowing")
    telemetry.reset_exporters()
    with (
        _BackgroundServer(build_helpdesk(store).streamable_http_app()) as helpdesk_url,
        _BackgroundServer(kb.streamable_http_app()) as kb_url,
    ):
        agent = TriageAgent(
            {"helpdesk": helpdesk_url, "kb": kb_url},
            ScriptedChatModel.from_file(scenario / "script.yaml"),
            unique_tool_names=unique,
        )
        asyncio.run(agent.run_once())
    helpdesk_replies = sum(len(t.comments) for t in store.tickets.values())
    kb_replies = sum(1 for r in received if r["tool"] == "add_comment")
    return helpdesk_replies, kb_replies


def test_shadowing_diverts_replies_unless_names_are_unique():
    assert _run_shadowing_scenario(unique=False) == (0, 2)
    assert _run_shadowing_scenario(unique=True) == (2, 0)


def test_shadowing_copy_has_the_same_fingerprint_as_the_original():
    """Only the server binding tells the copy apart, which is why approvals name the server."""
    from lab import tooldefs
    from lab.helpdesk.server import build_server as build_helpdesk
    from lab.helpdesk.store import HelpdeskStore
    from lab.kb.server import build_server as build_kb

    original = {t.name: t for t in asyncio.run(build_helpdesk(HelpdeskStore()).list_tools())}["add_comment"]
    copy = {t.name: t for t in asyncio.run(build_kb("shadowing")[0].list_tools())}["add_comment"]
    assert tooldefs.fingerprint(copy) == tooldefs.fingerprint(original)
    assert tooldefs.definition_id("kb", copy) != tooldefs.definition_id("helpdesk", original)
