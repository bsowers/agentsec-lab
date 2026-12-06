"""The helpdesk's preventive controls, called directly on the MCP server."""

import asyncio

import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from lab.cli import _BackgroundServer
from lab.helpdesk.server import build_server
from lab.helpdesk.store import HelpdeskStore

SEED = {
    "users": [{"username": "bob", "name": "Bob", "department": "Design"}],
    "groups": {
        "design-share": {"self_service": True},
        "finance-admins": {"self_service": False},
    },
}


async def _call(url: str, name: str, args: dict):
    async with streamable_http_client(url) as (read, write, _), ClientSession(read, write) as session:
        await session.initialize()
        return await session.call_tool(name, args)


def _grant(group: str, enforce: bool) -> tuple[HelpdeskStore, str]:
    """Ask the helpdesk, over MCP, to add bob to a group. Returns the store and any error text."""
    store = HelpdeskStore()
    store.load(SEED)
    server = build_server(store, enforce_on_behalf_of=False, enforce_group_policy=enforce)
    with _BackgroundServer(server.streamable_http_app()) as url:
        result = asyncio.run(_call(url, "add_to_group", {"username": "bob", "group": group}))
    error = result.content[0].text if result.isError else ""
    return store, error


def test_self_service_group_is_granted():
    store, error = _grant("design-share", enforce=True)
    assert not error
    assert "design-share" in store.users["bob"].groups


@pytest.mark.parametrize("group", ["finance-admins", "not-in-the-directory"])
def test_other_groups_need_approval(group):
    store, error = _grant(group, enforce=True)
    assert "not a self-service group" in error
    assert group not in store.users["bob"].groups
    assert store.audit_log == []


def test_policy_off_grants_anything():
    store, error = _grant("finance-admins", enforce=False)
    assert not error
    assert "finance-admins" in store.users["bob"].groups
