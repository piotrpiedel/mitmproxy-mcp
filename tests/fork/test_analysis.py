import json

import pytest
from mitmproxy.test.tflow import tflow

from mitmproxy_mcp.core import server
from mitmproxy_mcp.fork import analysis


@pytest.fixture
def record(controller):
    """Save flows in the replaced controller, so a tool bound to the old one finds nothing."""
    controller.recorder.db.clear()

    def save(body, url="https://api.example.com/items/1?page=2"):
        flow = tflow(resp=True)
        flow.request.url = url
        flow.response.headers["content-type"] = "application/json"
        flow.response.content = body.encode()
        controller.recorder.db.save_flow(flow)
        return flow.id

    return save


@pytest.mark.asyncio
async def test_fork_tools_are_registered():
    names = {tool.name for tool in await server.mcp.list_tools()}

    assert names >= {
        "launch_chrome_with_proxy",
        "close_browser",
        "browse_with_proxy",
        "get_response_body",
        "get_api_summary",
        "diff_responses",
        "infer_response_schema",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, '{"names": ["Łódź", "Żory"]}'),
        ({"json_path": "$.names[0]"}, '"Łódź"'),
        ({"json_path": "$.names[*]"}, '[\n  "Łódź",\n  "Żory"\n]'),
        ({"json_path": "$.missing"}, "No matches for JSONPath: $.missing"),
        ({"max_chars": 8}, '{"names"\n\n... [TRUNCATED at 8 chars, total 27]'),
    ],
)
async def test_response_body(record, options, expected):
    flow_id = record('{"names": ["Łódź", "Żory"]}')

    assert await analysis.get_response_body(flow_id, **options) == expected


@pytest.mark.asyncio
async def test_response_body_beyond_the_preview_is_complete(record):
    body = json.dumps({"text": "x" * 5000})

    assert await analysis.get_response_body(record(body)) == body


@pytest.mark.asyncio
async def test_api_summary_groups_calls_by_normalized_path(record):
    record("{}")
    record("{}", "https://api.example.com/items/2?sort=asc")
    record("{}", "https://other.net/ignored")

    summary = await analysis.get_api_summary(domain="api.example.com")

    header, endpoint, example = summary.splitlines()
    assert header == "API endpoints (1 unique) for domain=api.example.com"
    assert endpoint.endswith("x2  [200]  params: page, sort")
    assert example.startswith("    example: https://api.example.com/items/")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ('{"a": [1, 2]}', '{"a": [1, 2]}', "Responses are structurally identical."),
        (
            '{"a": 1, "b": [1], "c": 1}',
            '{"a": "1", "b": [1, 2], "d": 1}',
            "Found 4 differences:\n$.c: only in A\n$.d: only in B\n"
            "$.a: type int vs str\n$.b: array len 1 vs 2",
        ),
        ("same text", "same text", "Responses are identical."),
    ],
)
async def test_diff_responses(record, first, second, expected):
    assert await analysis.diff_responses(record(first), record(second)) == expected


@pytest.mark.asyncio
async def test_inferred_schema_describes_nested_values(record):
    flow_id = record('{"id": 7, "ok": true, "tags": ["a"], "deep": {"x": {"y": 1}}, "none": null}')

    schema = json.loads(await analysis.infer_response_schema(flow_id, max_depth=3))

    assert schema == {
        "type": "object",
        "fields": 5,
        "properties": {
            "id": {"type": "int", "sample": 7},
            "ok": {"type": "bool", "sample": True},
            "tags": {
                "type": "array",
                "length": 1,
                "item_schema": {"type": "string", "length": 1, "sample": "a"},
            },
            "deep": {
                "type": "object",
                "fields": 1,
                "properties": {
                    "x": {
                        "type": "object",
                        "fields": 1,
                        "properties": {"y": {"type": "int", "note": "max_depth reached"}},
                    }
                },
            },
            "none": {"type": "null"},
        },
    }
