"""Upstream tools registered again with the fork's additions around them."""

import asyncio
import functools
import json
from typing import Any, Callable, Optional

# Read `server.controller` at call time: server.start() replaces the controller.
from ..core import server
from .controller import response_preview_from
from .imports import import_base_dir
from .json_arrays import describe_json_array


def override_tool(upstream: Callable, description: Optional[str] = None) -> Callable:
    """Register the function in place of `upstream`, under its name and with its parameters."""

    def register(replacement: Callable) -> Callable:
        tool = functools.wraps(upstream)(replacement)
        server.mcp.remove_tool(upstream.__name__)
        server.mcp.add_tool(tool, description=description)
        return tool

    return register


def _stored_body(flow_id: str) -> Optional[str]:
    return server.controller.recorder.db.get_response_body(flow_id)


def _size_filler(flow_id: str) -> str:
    """Stands in for the body where upstream only takes its length."""
    return "x" * (server.controller.recorder.db.get_response_size(flow_id) or 0)


@override_tool(server.start_proxy)
async def start_proxy(*args: Any, **kwargs: Any) -> str:
    reply = await server.start_proxy(*args, **kwargs)
    controller = server.controller
    return reply + controller.network.lan_notice(controller.running, controller.port)


@override_tool(
    server.set_scope,
    description='Record only these domains and their subdomains ("*.x.com" = "x.com"); empty = all.',
)
async def set_scope(*args: Any, **kwargs: Any) -> str:
    return await server.set_scope(*args, **kwargs)


@override_tool(server.extract_session_variable)
async def extract_session_variable(*args: Any, **kwargs: Any) -> str:
    with response_preview_from(_stored_body):
        return await server.extract_session_variable(*args, **kwargs)


@override_tool(server.extract_from_flow)
async def extract_from_flow(*args: Any, **kwargs: Any) -> str:
    with response_preview_from(_stored_body):
        reply = await server.extract_from_flow(*args, **kwargs)
    try:
        return json.dumps(json.loads(reply), indent=2, ensure_ascii=False)
    except json.JSONDecodeError:
        return reply


@override_tool(server.get_flow_schema)
async def get_flow_schema(flow_id: str, *args: Any, **kwargs: Any) -> str:
    try:
        parsed = json.loads(_stored_body(flow_id) or "")
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, list):
        return json.dumps(describe_json_array(parsed, server._json_type_name), indent=2)
    with response_preview_from(_stored_body):
        return await server.get_flow_schema(flow_id, *args, **kwargs)


@override_tool(server.fuzz_endpoint)
async def fuzz_endpoint(*args: Any, **kwargs: Any) -> str:
    with response_preview_from(_size_filler):
        return await server.fuzz_endpoint(*args, **kwargs)


def _import_error(message: str) -> str:
    return json.dumps({"status": "error", "message": message})


# Rewritten rather than wrapped: upstream fixes the allowed directory inside the tool.
@override_tool(server.load_traffic_file)
async def load_traffic_file(
    file_path: str, append: bool = False, scope: Optional[str] = None
) -> str:
    domains = [d.strip() for d in scope.split(",") if d.strip()] if scope else None
    try:
        path = server._validate_contained_path(file_path, import_base_dir(file_path))
    except PermissionError as e:
        return _import_error(str(e))
    except Exception as e:
        return _import_error(f"Invalid path: {e}")

    try:
        stats = await asyncio.to_thread(
            server.controller.recorder.db.import_from_file,
            str(path),
            append=append,
            scope=domains,
        )
    except Exception as e:
        return _import_error(str(e))
    counts = {key: stats[key] for key in ("imported", "skipped", "errors")}
    return json.dumps({"status": "ok", **counts})
