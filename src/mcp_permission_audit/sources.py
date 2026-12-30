"""Reading input documents and mapping parsed paths back to line numbers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import PathPart


class InputError(Exception):
    """An input file is missing, unreadable or not a format we understand."""


def strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments and trailing commas (VS Code style JSONC)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            # keep newlines so line numbers stay correct
            chunk = text[i : (end + 2 if end != -1 else n)]
            out.append("\n" * chunk.count("\n"))
            i = end + 2 if end != -1 else n
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_document(path: str | Path) -> tuple[Any, str]:
    """Parse a JSON, JSONC or YAML file. Returns ``(data, raw_text)``."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except FileNotFoundError as exc:
        raise InputError(f"{path}: file not found") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"{path}: cannot read ({exc})") from exc

    if p.suffix.lower() in (".yaml", ".yml"):
        return _load_yaml(text, path), text
    try:
        return json.loads(text), text
    except json.JSONDecodeError:
        pass
    try:
        return json.loads(strip_jsonc(text)), text
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc


def _load_yaml(text: str, path: str | Path) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise InputError(
            f"{path}: YAML input needs PyYAML (pip install 'mcp-permission-audit[yaml]')"
        ) from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise InputError(f"{path}: invalid YAML ({exc})") from exc


def locate_line(text: str, path: tuple[PathPart, ...]) -> int | None:
    """Best-effort line number of the last key in ``path`` inside ``text``.

    Walks the keys in order, each search starting where the previous key was
    found. Works for both JSON (``"key":``) and YAML (``key:``). List indices
    are skipped. Returns ``None`` if no key could be found.
    """
    pos = 0
    found_any = False
    for part in path:
        if isinstance(part, int):
            continue
        key = re.escape(str(part))
        pattern = re.compile(rf"""(?:"{key}"|'{key}'|(?<![\w-]){key})\s*:""")
        match = pattern.search(text, pos)
        if not match:
            # value-like parts (e.g. a tool name inside a list) - try as a quoted string
            match = re.compile(rf"""["']{key}["']""").search(text, pos)
        if not match:
            break
        pos = match.start()
        found_any = True
    if not found_any:
        return None
    return text.count("\n", 0, pos) + 1
