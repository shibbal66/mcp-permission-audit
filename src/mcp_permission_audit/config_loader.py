"""Turn MCP client config documents into :class:`Server` objects.

Supported shapes (detected from content, the client from the file name):

* ``{"mcpServers": {...}}`` - Claude Desktop, Claude Code ``.mcp.json``,
  Cursor ``.cursor/mcp.json``, Cline, Windsurf and most other clients
* ``{"servers": {...}}`` - VS Code ``.vscode/mcp.json`` and the generic form
* ``{"mcp": {"servers": {...}}}`` - VS Code user/workspace ``settings.json``
* ``{"projects": {"<path>": {"mcpServers": {...}}}}`` - Claude Code ``~/.claude.json``
* ``{"context_servers": {...}}`` - Zed
* ``servers`` / ``mcpServers`` as a *list* of entries with a ``name`` (YAML style)
* ``{"permissions": {"allow"|"ask"|"deny": [...]}}`` - Claude Code settings,
  read only for its ``mcp__server__tool`` approval rules
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePath
from typing import Any

from .models import Location, Server

SERVER_KEYS = ("mcpServers", "servers", "context_servers")
AUTO_APPROVE_KEYS = ("autoApprove", "alwaysAllow", "auto_approve")
REQUIRE_APPROVAL_KEYS = ("requireApproval", "requiresApproval", "require_approval")
DENY_KEYS = ("deniedTools", "denied_tools")
ROOT_KEYS = ("roots", "allowedDirectories", "allowed_directories")
URL_KEYS = ("url", "serverUrl", "httpUrl")


@dataclass
class ApprovalRule:
    """``server``/``tool`` may be ``"*"``; ``status`` is auto | required | denied."""

    server: str
    tool: str
    status: str
    location: Location


@dataclass
class LoadedConfig:
    servers: list[Server] = field(default_factory=list)
    approvals: list[ApprovalRule] = field(default_factory=list)


def detect_client(path: str) -> str:
    p = PurePath(path)
    name, parent = p.name.lower(), p.parent.name.lower()
    if name == "claude_desktop_config.json":
        return "claude-desktop"
    if name in (".mcp.json", ".claude.json") or parent == ".claude":
        return "claude-code"
    if parent == ".cursor":
        return "cursor"
    if parent == ".vscode" or name == "settings.json":
        return "vscode"
    if name == "cline_mcp_settings.json":
        return "cline"
    return "generic"


def is_config(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    if any(k in data for k in SERVER_KEYS) or "projects" in data:
        return True
    if isinstance(data.get("mcp"), dict) and "servers" in data["mcp"]:
        return True
    return isinstance(data.get("permissions"), dict)


def load_config(data: dict[str, Any], path: str) -> LoadedConfig:
    client = detect_client(path)
    result = LoadedConfig()
    base = Location(file=path)

    blocks: list[tuple[Any, Location]] = []
    for key in SERVER_KEYS:
        if key in data:
            blocks.append((data[key], base.child(key)))
    if isinstance(data.get("mcp"), dict) and "servers" in data["mcp"]:
        blocks.append((data["mcp"]["servers"], base.child("mcp", "servers")))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, cfg in projects.items():
            if isinstance(cfg, dict) and isinstance(cfg.get("mcpServers"), dict):
                blocks.append((cfg["mcpServers"], base.child("projects", proj, "mcpServers")))

    for block, loc in blocks:
        for name, entry, entry_loc in _entries(block, loc):
            server = _parse_server(name, entry, entry_loc, client)
            result.servers.append(server)
            result.approvals.extend(_inline_approvals(name, entry, entry_loc))

    perms = data.get("permissions")
    if isinstance(perms, dict):
        result.approvals.extend(_claude_code_permissions(perms, base.child("permissions")))
    return result


def _entries(block: Any, loc: Location) -> list[tuple[str, dict[str, Any], Location]]:
    out: list[tuple[str, dict[str, Any], Location]] = []
    if isinstance(block, dict):
        for name, entry in block.items():
            if isinstance(entry, dict):
                out.append((str(name), entry, loc.child(str(name))))
    elif isinstance(block, list):
        for i, entry in enumerate(block):
            if isinstance(entry, dict) and entry.get("name"):
                out.append((str(entry["name"]), entry, loc.child(i)))
    return out


def _str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    if isinstance(value, str):
        return [value]
    return []


def _str_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items() if v is not None}


def _parse_server(name: str, entry: dict[str, Any], loc: Location, client: str) -> Server:
    command = entry.get("command")
    args = _str_list(entry.get("args"))
    env = _str_dict(entry.get("env"))
    if isinstance(command, dict):  # Zed: {"command": {"path", "args", "env"}}
        args = _str_list(command.get("args")) or args
        env = _str_dict(command.get("env")) or env
        command = command.get("path")
    elif isinstance(command, list):  # some YAML configs put argv in one list
        argv = _str_list(command)
        command, args = (argv[0] if argv else None), argv[1:] + args

    url = next((str(entry[k]) for k in URL_KEYS if entry.get(k)), None)
    declared = str(entry.get("type") or entry.get("transport") or "").lower()
    if declared in ("sse",):
        transport = "sse"
    elif declared in ("http", "streamable-http", "streamablehttp") or (url and not command):
        transport = "http"
    elif command:
        transport = "stdio"
    else:
        transport = declared or "unknown"

    roots: list[str] = []
    for key in ROOT_KEYS:
        roots.extend(_str_list(entry.get(key)))

    return Server(
        name=name,
        transport=transport,
        command=str(command) if command else None,
        args=args,
        env=env,
        url=url,
        headers=_str_dict(entry.get("headers")),
        roots=roots,
        client=client,
        location=loc,
    )


def _inline_approvals(name: str, entry: dict[str, Any], loc: Location) -> list[ApprovalRule]:
    rules: list[ApprovalRule] = []
    for keys, status in (
        (AUTO_APPROVE_KEYS, "auto"),
        (REQUIRE_APPROVAL_KEYS, "required"),
        (DENY_KEYS, "denied"),
    ):
        for key in keys:
            if key not in entry:
                continue
            value = entry[key]
            where = loc.child(key)
            if value is True or value in ("*", "all", "always"):
                rules.append(ApprovalRule(name, "*", status, where))
            else:
                rules.extend(
                    ApprovalRule(name, t, status, where.child(t)) for t in _str_list(value)
                )
    return rules


def _claude_code_permissions(perms: dict[str, Any], loc: Location) -> list[ApprovalRule]:
    """Parse ``mcp__server`` / ``mcp__server__*`` / ``mcp__server__tool`` entries."""
    rules: list[ApprovalRule] = []
    for key, status in (("allow", "auto"), ("ask", "required"), ("deny", "denied")):
        for entry in _str_list(perms.get(key)):
            if not entry.startswith("mcp__"):
                continue
            parts = entry[len("mcp__") :].split("__", 1)
            server = parts[0]
            tool = parts[1] if len(parts) > 1 and parts[1] else "*"
            rules.append(ApprovalRule(server, tool, status, loc.child(key, entry)))
    if perms.get("defaultMode") == "bypassPermissions":
        rules.append(ApprovalRule("*", "*", "auto", loc.child("defaultMode")))
    return rules


def apply_approvals(servers: list[Server], rules: list[ApprovalRule]) -> None:
    """Attach approval rules to every server they name (``"*"`` = all servers)."""
    for rule in rules:
        for server in servers:
            if rule.server not in ("*", server.name):
                continue
            policy = server.approval
            if rule.tool == "*":
                if rule.status == "auto":
                    policy.auto_approve_all = True
                elif rule.status == "required":
                    policy.requires_approval_all = True
                else:
                    policy.denied.update(t.name for t in server.tools)
                policy.evidence.setdefault("*", rule.location)
            else:
                target = {
                    "auto": policy.auto_approved,
                    "required": policy.requires_approval,
                    "denied": policy.denied,
                }[rule.status]
                target.add(rule.tool)
                policy.evidence.setdefault(rule.tool, rule.location)
