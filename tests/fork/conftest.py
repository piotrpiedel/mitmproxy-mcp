import asyncio
import types

import pytest

from mitmproxy_mcp.core import server


class FakeMaster:
    """Stands in for DumpMaster: records its addons and runs until it is shut down."""

    def __init__(self, opts, **kwargs):
        self.options = opts
        self.added = []
        self.addons = types.SimpleNamespace(add=self.added.append, get=lambda name: None)
        self.stopped = asyncio.Event()

    async def run(self):
        await self.stopped.wait()

    def shutdown(self):
        self.stopped.set()


@pytest.fixture
def controller(monkeypatch):
    """A new controller in place of the global one, as server.start() installs it."""
    replacement = server.MitmController()
    replacement.allow_remote_bind = True
    monkeypatch.setattr(server, "controller", replacement)
    monkeypatch.setattr(server, "DumpMaster", FakeMaster)
    return replacement
