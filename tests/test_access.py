"""The access agent's server: shutdown cleanup."""

import asyncio
import contextlib

import pytest

from lab.agents.access import closing_model_client
from lab.agents.scripted import ScriptedChatModel


class _Client:
    closed = False

    async def close(self) -> None:
        self.closed = True


@contextlib.asynccontextmanager
async def _shutdown_fails(app):
    yield
    raise RuntimeError("shutdown failed")


def test_model_client_is_closed_even_when_server_shutdown_raises():
    model = ScriptedChatModel(script={})
    client = _Client()
    object.__setattr__(model, "root_async_client", client)
    lifespan = closing_model_client(_shutdown_fails, model)

    async def run() -> None:
        async with lifespan(None):
            pass

    with pytest.raises(RuntimeError, match="shutdown failed"):
        asyncio.run(run())
    assert client.closed
