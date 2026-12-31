import hashlib
import inspect
import json
import sys

import pytest
from mcp.server.fastmcp.tools import Tool
from mitmproxy.test.tflow import tflow

from mitmproxy_mcp.core import server
from mitmproxy_mcp.fork import server as fork_server
from mitmproxy_mcp.fork import tool_overrides
from mitmproxy_mcp.fork.controller import ForkController

OVERRIDDEN_TOOLS = [
    "start_proxy",
    "set_scope",
    "get_flow_schema",
    "load_traffic_file",
    "extract_from_flow",
    "extract_session_variable",
    "fuzz_endpoint",
]
# fork.tool_overrides.load_traffic_file replaces this source instead of wrapping it.
UPSTREAM_LOAD_TRAFFIC_FILE_SHA256 = "b0e983da43ea518877468d5742844c020d987d8b06b9dad8a1fce4cba3e3bae0"


def recorded_flow(content):
    flow = tflow(resp=True)
    flow.response.content = content.encode()
    server.controller.recorder.db.save_flow(flow)
    return flow.id


@pytest.mark.asyncio
@pytest.mark.parametrize("name", OVERRIDDEN_TOOLS)
async def test_override_takes_the_parameters_of_the_upstream_tool(name):
    registered = {tool.name: tool for tool in await server.mcp.list_tools()}

    assert registered[name].inputSchema == Tool.from_function(getattr(server, name)).parameters
    assert server.mcp._tool_manager.get_tool(name).fn is getattr(tool_overrides, name)


@pytest.mark.parametrize("name", OVERRIDDEN_TOOLS)
def test_override_accepts_whatever_upstream_may_add(name):
    override = inspect.signature(getattr(tool_overrides, name), follow_wrapped=False)
    upstream = inspect.signature(getattr(server, name)).parameters
    if name != "load_traffic_file":
        upstream = [*upstream, "added_by_a_later_upstream"]

    override.bind(**dict.fromkeys(upstream))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("body", "schema"),
    [
        (json.dumps({"text": "x" * 5000, "id": 1}), {"text": "str", "id": "int"}),
        (
            json.dumps([{"id": 1, "text": "x" * 5000}, {"id": 2}]),
            {"type": "array", "length": 2, "item_keys": {"id": "int", "text": "str"}},
        ),
    ],
)
async def test_schema_is_inferred_from_the_whole_response(body, schema):
    flow_id = recorded_flow(body)

    reply = await tool_overrides.get_flow_schema(flow_id)

    assert json.loads(reply) == schema


@pytest.mark.asyncio
async def test_extraction_reads_the_whole_response_and_keeps_non_ascii_text():
    flow_id = recorded_flow(json.dumps({"filler": "x" * 5000, "city": "Łódź"}))

    reply = await tool_overrides.extract_from_flow(flow_id, json_path="$.city")

    assert reply == '[\n  "Łódź"\n]'


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["replay_flow", "fuzz_endpoint"])
async def test_replayed_requests_go_to_the_listen_address(controller, monkeypatch, tool):
    used_proxies = []

    class RecordingSession:
        def __init__(self, proxies, **kwargs):
            used_proxies.append(proxies)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, **kwargs):
            raise ConnectionError("no network in tests")

    monkeypatch.setattr(server, "AsyncSession", fork_server.proxied_session(RecordingSession))
    controller.network.host = "::"
    controller.port = 9123
    flow_id = recorded_flow("{}")

    if tool == "replay_flow":
        await server.replay_flow(flow_id)
    else:
        await tool_overrides.fuzz_endpoint(flow_id, "q", "query", "xss")

    assert used_proxies == [{"http": "http://[::1]:9123", "https": "http://[::1]:9123"}]


def test_upstream_load_traffic_file_is_unchanged():
    source = inspect.getsource(server.load_traffic_file)

    assert hashlib.sha256(source.encode()).hexdigest() == UPSTREAM_LOAD_TRAFFIC_FILE_SHA256


def test_entry_point_runs_with_the_fork_controller(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["mitmproxy-mcp"])
    monkeypatch.setattr(server.mcp, "run", lambda: None)
    monkeypatch.setattr(server, "controller", server.controller)

    fork_server.start()

    assert type(server.controller) is ForkController
