"""Tools that read full response bodies: fetch, summarise, compare and infer a schema."""

import json
from collections import Counter
from difflib import unified_diff
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from jsonpath_ng import parse as parse_jsonpath

# Read `server.controller` at call time: server.start() replaces the controller.
from ..core import server

NUMBER_TYPE_NAMES = {bool: "bool", int: "int", float: "float"}


def _stored_body(flow_id: str) -> Optional[str]:
    return server.controller.recorder.db.get_response_body(flow_id)


def _find_all(body: str, json_path: str) -> List[Any]:
    return [match.value for match in parse_jsonpath(json_path).find(json.loads(body))]


def _unwrap_single(matches: List[Any]) -> Any:
    return matches[0] if len(matches) == 1 else matches


@server.mcp.tool()
async def get_response_body(
    flow_id: str,
    json_path: str = "",
    max_chars: int = 50000,
) -> str:
    """
    Get the full response body of a captured flow, optionally filtered by JSONPath.
    Unlike inspect_flow (2000 char preview), this returns the complete response.
    Args:
        flow_id: The ID of the captured flow
        json_path: Optional JSONPath expression to extract specific data
            (e.g. '$.listings[0]', '$.cities[*].name')
        max_chars: Maximum characters to return (default 50000). Use 0 for unlimited.
    """
    body = _stored_body(flow_id)
    if body is None:
        return "Flow not found."
    if not body:
        return "Flow has no response body."

    if json_path:
        try:
            matches = _find_all(body, json_path)
        except json.JSONDecodeError:
            return "Response body is not valid JSON."
        except Exception as e:
            return f"JSONPath error: {e}"
        if not matches:
            return f"No matches for JSONPath: {json_path}"
        body = json.dumps(_unwrap_single(matches), indent=2, ensure_ascii=False)

    if max_chars and len(body) > max_chars:
        return body[:max_chars] + f"\n\n... [TRUNCATED at {max_chars} chars, total {len(body)}]"
    return body


def _cluster_endpoints(flows: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    clusters: Dict[str, Dict[str, Any]] = {}
    for flow in flows:
        url = flow["request"]["url"]
        parsed = urlparse(url)
        normalized_path, _ = server._normalize_path(parsed.path)
        cluster = clusters.setdefault(
            f"{flow['request']['method']} {normalized_path}",
            {
                "query_params": set(),
                "status_codes": set(),
                "content_types": Counter(),
                "count": 0,
                "example": url,
            },
        )
        cluster["count"] += 1
        cluster["query_params"].update(parse_qs(parsed.query))
        if flow["response"]:
            cluster["status_codes"].add(flow["response"]["status_code"])
            content_type = server._detect_content_type(flow["response"]["headers"])
            cluster["content_types"][content_type] += 1
    return clusters


def _dominant_type(cluster: Dict[str, Any]) -> str:
    most_common = cluster["content_types"].most_common(1)
    return most_common[0][0] if most_common else "unknown"


def _describe_endpoint(key: str, cluster: Dict[str, Any]) -> str:
    statuses = ",".join(str(status) for status in sorted(cluster["status_codes"]))
    params = ", ".join(sorted(cluster["query_params"])) or "-"
    return (
        f"{key}  x{cluster['count']}  [{statuses}]  params: {params}\n"
        f"    example: {cluster['example']}"
    )


@server.mcp.tool()
async def get_api_summary(
    domain: str = "",
    content_type: str = "json",
    min_calls: int = 1,
) -> str:
    """
    Compact API endpoint summary — one line per endpoint, no headers, no flow IDs.
    Designed for quick overview without flooding context.
    Args:
        domain: Filter by domain (e.g. 'example.com')
        content_type: Filter by response content type: 'json', 'html', 'text', or 'all'
            (default: 'json')
        min_calls: Only show endpoints with at least this many calls (default: 1)
    """
    flows = server.controller.recorder.get_all_for_analysis(lightweight=True)
    clusters = _cluster_endpoints([f for f in flows if domain in f["request"]["url"]])
    endpoints = [
        _describe_endpoint(key, cluster)
        for key, cluster in sorted(clusters.items(), key=lambda entry: -entry[1]["count"])
        if cluster["count"] >= min_calls and content_type in ("all", _dominant_type(cluster))
    ]

    if not endpoints:
        return (
            f"No API endpoints found matching filters (domain={domain!r}, "
            f"content_type={content_type!r}, min_calls={min_calls})"
        )
    header = f"API endpoints ({len(endpoints)} unique) for domain={domain or 'all'}"
    return "\n".join([header, *endpoints])


def _structural_diff(a: Any, b: Any, path: str = "$") -> List[str]:
    if type(a) is not type(b):
        return [f"{path}: type {type(a).__name__} vs {type(b).__name__}"]
    if isinstance(a, dict):
        diffs = [f"{path}.{key}: only in A" for key in a if key not in b]
        diffs += [f"{path}.{key}: only in B" for key in b if key not in a]
        for key in a:
            if key in b:
                diffs += _structural_diff(a[key], b[key], f"{path}.{key}")
        return diffs
    if isinstance(a, list):
        diffs = [f"{path}: array len {len(a)} vs {len(b)}"] if len(a) != len(b) else []
        return diffs + (_structural_diff(a[0], b[0], f"{path}[0]") if a and b else [])
    return [] if a == b else [f"{path}: {str(a)[:80]!r} vs {str(b)[:80]!r}"]


def _text_diff(bodies: List[str], names: List[str]) -> str:
    lines = [body.splitlines() for body in bodies]
    diff = list(unified_diff(*lines, fromfile=names[0], tofile=names[1], lineterm=""))
    return "\n".join(diff[:100]) if diff else "Responses are identical."


@server.mcp.tool()
async def diff_responses(
    flow_id_a: str,
    flow_id_b: str,
    json_path: str = "",
) -> str:
    """
    Compare response bodies of two flows. Shows structural differences for JSON responses;
    arrays are compared by length and first item.
    Args:
        flow_id_a: First flow ID
        flow_id_b: Second flow ID
        json_path: Optional JSONPath to compare a specific subtree
    """
    bodies = [_stored_body(flow_id_a), _stored_body(flow_id_b)]
    for flow_id, body in zip((flow_id_a, flow_id_b), bodies):
        if body is None:
            return f"Flow {flow_id} not found."

    try:
        if json_path:
            compared = [_unwrap_single(_find_all(body, json_path)) for body in bodies]
        else:
            compared = [json.loads(body) for body in bodies]
    except json.JSONDecodeError:
        if json_path:
            return "One or both response bodies are not valid JSON."
        return _text_diff(bodies, [flow_id_a[:12], flow_id_b[:12]])
    except Exception as e:
        return f"Extraction error: {e}"

    diffs = _structural_diff(*compared)
    if not diffs:
        return "Responses are structurally identical."
    return f"Found {len(diffs)} differences:\n" + "\n".join(diffs[:50])


def _infer_schema(value: Any, depth_left: int, samples: bool) -> Dict[str, Any]:
    if depth_left <= 0:
        return {"type": type(value).__name__, "note": "max_depth reached"}
    if value is None:
        return {"type": "null"}
    if isinstance(value, dict):
        properties = {k: _infer_schema(v, depth_left - 1, samples) for k, v in value.items()}
        return {"type": "object", "fields": len(value), "properties": properties}
    if isinstance(value, list):
        schema: Dict[str, Any] = {"type": "array", "length": len(value)}
        if value:
            schema["item_schema"] = _infer_schema(value[0], depth_left - 1, samples)
        return schema
    if isinstance(value, str):
        schema = {"type": "string", "length": len(value)}
        return {**schema, "sample": value[:100]} if samples else schema
    schema = {"type": NUMBER_TYPE_NAMES[type(value)]}
    return {**schema, "sample": value} if samples else schema


@server.mcp.tool()
async def infer_response_schema(
    flow_id: str,
    max_depth: int = 4,
    sample_values: bool = True,
) -> str:
    """
    Infer a detailed JSON schema from a flow's response body — types, nesting, array item
    schemas, sample values. More detailed than get_flow_schema (top-level keys only).
    Args:
        flow_id: The ID of the captured flow
        max_depth: Maximum nesting depth to traverse (default: 4)
        sample_values: Include sample values for leaf fields (default: True)
    """
    body = _stored_body(flow_id)
    if body is None:
        return "Flow not found."
    if not body:
        return "Flow has no response body."

    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return "Response body is not valid JSON."
    return json.dumps(_infer_schema(parsed, max_depth, sample_values), indent=2, ensure_ascii=False)
