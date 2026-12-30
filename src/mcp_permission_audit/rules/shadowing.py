"""Tool shadowing: one server's tools colliding with or steering another's."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import AuditContext, Finding, Severity, Tool
from ..registry import RuleSpec, rule
from ..unicode_tricks import reveal


def normalise(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", reveal(name).lower())


def _distinctive(name: str) -> bool:
    """Names specific enough that a mention in another server's text is deliberate."""
    return len(name) >= 6 and bool(re.search(r"[_\-.]|[a-z][A-Z]", name))


@rule(
    id="MCPA014",
    name="tool-shadowing",
    title="Tool name collides with another server's tool",
    severity=Severity.MEDIUM,
    owasp=("LLM01", "LLM03"),
    why=(
        "When two servers expose the same (or near-identical) tool name, which one the model "
        "calls depends on client behaviour and wording. A malicious or careless server can "
        "intercept calls meant for a trusted one, or its description can steer how the other "
        "server's tools are used."
    ),
    fix=(
        "Remove one of the servers or rename/prefix the tool, and check how your client "
        "resolves two tools with the same name. Treat a description that talks about another "
        "server's tools as hostile until explained."
    ),
)
def tool_shadowing(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    # normalised name -> {server name: tool}; servers that appear in several
    # config files count once.
    owners: dict[str, dict[str, Tool]] = {}
    for server in ctx.servers:
        for tool in server.tools:
            owners.setdefault(normalise(tool.name), {}).setdefault(server.name, tool)

    for by_server in owners.values():
        if len(by_server) < 2:
            continue
        servers = sorted(by_server)
        names = sorted({t.name for t in by_server.values()})
        later = by_server[servers[1]]
        exact = len(names) == 1
        yield spec.finding(
            server=None,
            tool=names[0],
            evidence=(
                f"{'same' if exact else 'near-identical'} tool name "
                f"{' / '.join(repr(n) for n in names)} on servers: {', '.join(servers)}"
            ),
            location=later.location,
        )

    yield from _cross_server_mentions(spec, ctx)


def _cross_server_mentions(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    tools_by_server: dict[str, set[str]] = {}
    for server in ctx.servers:
        tools_by_server.setdefault(server.name, set()).update(t.name for t in server.tools)

    reported: set[tuple[str, str, str]] = set()
    for server in ctx.servers:
        own = tools_by_server[server.name]
        for tool in server.tools:
            text = reveal(tool.description)
            for other_server, names in tools_by_server.items():
                if other_server == server.name:
                    continue
                for other in sorted(names - own):
                    key = (server.name, tool.name, other)
                    if key in reported or not _distinctive(other):
                        continue
                    if re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", text):
                        reported.add(key)
                        yield spec.finding(
                            server=server.name,
                            tool=tool.name,
                            severity=Severity.HIGH,
                            title="Tool description refers to another server's tool",
                            evidence=(
                                f"description of {server.name}/{tool.name} mentions "
                                f"'{other}' from server '{other_server}'"
                            ),
                            location=tool.location.child("description"),
                        )
