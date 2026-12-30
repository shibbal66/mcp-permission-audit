"""Assemble an :class:`AuditContext` from files on disk."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Sequence
from pathlib import Path

from .config_loader import ApprovalRule, apply_approvals, is_config, load_config
from .manifest_loader import is_manifest, load_tools, server_name_for
from .models import AuditContext, Location, Server, Tool
from .sources import InputError, load_document

# Project-level files looked for when no paths are given. Only the current
# directory is searched: user-level configs are never read implicitly.
DEFAULT_PROJECT_FILES = (
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    "mcp.json",
)


def discover(root: str | Path = ".") -> list[str]:
    base = Path(root)
    return [str(base / rel) for rel in DEFAULT_PROJECT_FILES if (base / rel).is_file()]


def parse_manifest_arg(arg: str) -> tuple[str | None, str]:
    """``NAME=PATH`` or ``PATH``. A path containing ``=`` that exists wins."""
    if "=" in arg and not Path(arg).exists():
        name, _, path = arg.partition("=")
        if name and path:
            return name, path
    return None, arg


def attach_tools(ctx: AuditContext, server_name: str, tools: list[Tool]) -> None:
    """Give ``tools`` to every server called ``server_name``, or add a stub server."""
    matches = [s for s in ctx.servers if s.name == server_name]
    if not matches:
        loc = tools[0].location if tools else Location()
        stub = Server(name=server_name, from_config=False, location=Location(file=loc.file))
        ctx.servers.append(stub)
        matches = [stub]
    for i, server in enumerate(matches):
        server.tools.extend(tools if i == 0 else copy.deepcopy(tools))


def build_context(
    paths: Sequence[str],
    manifests: Iterable[str] = (),
    *,
    max_description_length: int = 1500,
) -> tuple[AuditContext, list[ApprovalRule]]:
    """Load configs and manifests. Approval rules are returned, not yet applied,
    so callers can attach more tools (``--live``) before applying them."""
    ctx = AuditContext(max_description_length=max_description_length)
    approvals: list[ApprovalRule] = []
    pending_manifests: list[tuple[str | None, str]] = [parse_manifest_arg(m) for m in manifests]

    for path in paths:
        data, text = load_document(path)
        ctx.sources[str(path)] = text
        if is_manifest(data):
            pending_manifests.append((None, str(path)))
        elif is_config(data):
            loaded = load_config(data, str(path))
            ctx.servers.extend(loaded.servers)
            approvals.extend(loaded.approvals)
        else:
            raise InputError(
                f"{path}: not a recognised MCP config (mcpServers/servers/...) "
                "or tool manifest (tools/list result)"
            )

    for explicit, path in pending_manifests:
        data, text = load_document(path)
        ctx.sources[path] = text
        if not is_manifest(data):
            raise InputError(f"{path}: not a tool manifest (expected a 'tools' list)")
        attach_tools(ctx, server_name_for(data, path, explicit), load_tools(data, path, text))
    return ctx, approvals


def load_context(
    paths: Sequence[str], manifests: Iterable[str] = (), *, max_description_length: int = 1500
) -> AuditContext:
    """Library entry point: load everything and apply approval rules."""
    ctx, approvals = build_context(paths, manifests, max_description_length=max_description_length)
    apply_approvals(ctx.servers, approvals)
    return ctx
