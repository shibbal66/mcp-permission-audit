"""Parse MCP tool manifests: what a server returned from ``tools/list``.

Accepted shapes:

* ``{"tools": [...]}`` - the ``tools/list`` result object
* ``{"jsonrpc": "2.0", "id": 1, "result": {"tools": [...]}}`` - the raw response
* ``[...]`` - a bare list of tool objects

An optional top-level ``"server": "<name>"`` names the server the tools belong
to; otherwise the name comes from the command line or the file name.
"""

from __future__ import annotations

import re
from pathlib import PurePath
from typing import Any

from .models import Location, Tool


def tool_list(data: Any) -> tuple[list[Any], tuple[str | int, ...]] | None:
    """Return ``(tools, path_to_list)`` if ``data`` looks like a manifest."""
    if isinstance(data, list) and data and all(_looks_like_tool(t) for t in data):
        return data, ()
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("tools"), list):
        return data["tools"], ("tools",)
    result = data.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        return result["tools"], ("result", "tools")
    return None


def is_manifest(data: Any) -> bool:
    return tool_list(data) is not None


def _looks_like_tool(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and ("inputSchema" in item or "description" in item)
    )


def server_name_for(data: Any, path: str, explicit: str | None = None) -> str:
    """Explicit name > ``"server"`` field > file name without ``.json``/``.tools``."""
    if explicit:
        return explicit
    if isinstance(data, dict) and isinstance(data.get("server"), str) and data["server"]:
        return data["server"]
    stem = PurePath(path).name
    stem = re.sub(r"\.(json|ya?ml)$", "", stem, flags=re.I)
    stem = re.sub(r"[._-](tools|manifest|tools-list)$", "", stem, flags=re.I)
    return stem or "unnamed"


def load_tools(data: Any, path: str, text: str | None = None) -> list[Tool]:
    """Build :class:`Tool` objects; each gets the line of its ``name`` when known."""
    found = tool_list(data)
    if found is None:
        return []
    items, list_path = found
    tools: list[Tool] = []
    for i, item in enumerate(items):
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        name = item["name"]
        loc = Location(file=path, path=(*list_path, i), line=_name_line(text, name))
        schema = item.get("inputSchema")
        annotations = item.get("annotations")
        tools.append(
            Tool(
                name=name,
                description=str(item.get("description") or ""),
                title=str(item["title"]) if item.get("title") else None,
                input_schema=schema if isinstance(schema, dict) else {},
                annotations=annotations if isinstance(annotations, dict) else {},
                location=loc,
            )
        )
    return tools


def _name_line(text: str | None, name: str) -> int | None:
    if not text:
        return None
    match = re.search(rf"""["']?name["']?\s*:\s*["']{re.escape(name)}["']""", text)
    if not match:
        return None
    return text.count("\n", 0, match.start()) + 1
