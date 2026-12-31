"""Schema of a top-level JSON array for get_flow_schema."""

from typing import Any, Callable, Dict, List


def describe_json_array(items: List[Any], type_name: Callable[[Any], str]) -> Dict[str, Any]:
    """Summarise an array by its length and the keys of its first object."""
    summary: Dict[str, Any] = {"type": "array", "length": len(items)}
    if items and isinstance(items[0], dict):
        summary["item_keys"] = {key: type_name(value) for key, value in items[0].items()}
    return summary
