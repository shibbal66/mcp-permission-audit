"""Small builders so rule tests read like the scenario they check."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_permission_audit.config_loader import ApprovalRule, apply_approvals
from mcp_permission_audit.models import AuditContext, Finding, Location, Server, Tool
from mcp_permission_audit.registry import get_rule

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples"


def tool(
    name: str,
    description: str = "",
    props: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
) -> Tool:
    schema = {"type": "object", "properties": props or {}}
    return Tool(
        name=name,
        description=description,
        input_schema=schema,
        annotations=annotations or {},
        location=Location(file="tools.json", path=("tools", 0)),
    )


def server(name: str = "srv", *tools: Tool, **fields: Any) -> Server:
    srv = Server(name=name, location=Location(file="mcp.json", path=("mcpServers", name)), **fields)
    if srv.command and srv.transport == "unknown":
        srv.transport = "stdio"
    srv.tools.extend(tools)
    return srv


def ctx(*servers: Server, approvals: list[ApprovalRule] | None = None) -> AuditContext:
    context = AuditContext(servers=list(servers))
    apply_approvals(context.servers, approvals or [])
    return context


def allow(server_name: str, tool_name: str = "*", status: str = "auto") -> ApprovalRule:
    return ApprovalRule(server_name, tool_name, status, Location(file="settings.json"))


def run(rule_id: str, context: AuditContext) -> list[Finding]:
    return list(get_rule(rule_id).func(context))


def write_json(directory: Path, name: str, data: Any) -> str:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return str(path)


def fake_token(prefix: str, length: int, alphabet: str = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU") -> str:
    """Build token-shaped test strings at runtime so no literal token sits in the repo."""
    body = (alphabet * (length // len(alphabet) + 1))[:length]
    return prefix + body
