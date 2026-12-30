"""Excessive agency: side-effecting tools and human approval."""

from __future__ import annotations

from collections.abc import Iterator

from ..capabilities import classify, command_parameter, name_capability
from ..models import AuditContext, Finding, Severity
from ..registry import RuleSpec, rule

APPROVAL_FIX = (
    "Require a human confirmation for this tool: remove it from the auto-approve list "
    "(autoApprove / alwaysAllow / permissions.allow) or add it to the server's "
    "requireApproval list, and keep read-only tools as the only auto-approved ones."
)


@rule(
    id="MCPA001",
    name="destructive-tool-auto-approved",
    title="Side-effecting tool is auto-approved",
    severity=Severity.HIGH,
    owasp=("LLM06",),
    why=(
        "The agent can call this tool without anyone confirming it. A prompt injection in any "
        "content the agent reads (an email, a web page, a ticket) can then trigger the action."
    ),
    fix=APPROVAL_FIX,
)
def destructive_auto_approved(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for tool in server.tools:
            if tool.name not in server.approval.auto_approved:
                continue  # blanket "*" approvals are reported once by MCPA003
            if server.approval.status(tool.name) != "auto":
                continue
            cap = classify(tool)
            if cap is None:
                continue
            where = server.approval.where(tool.name)
            yield spec.finding(
                server=server.name,
                tool=tool.name,
                severity=cap.severity,
                title=f"{cap.category.capitalize()} tool is auto-approved",
                evidence=f"{cap.reason}; listed as auto-approved"
                + (f" at {where.pointer}" if where else ""),
                location=where or tool.location,
            )


@rule(
    id="MCPA002",
    name="destructive-tool-no-approval-declared",
    title="Side-effecting tools with no approval step declared",
    severity=Severity.MEDIUM,
    owasp=("LLM06",),
    why=(
        "Nothing in the audited files says a person confirms these calls. Many desktop clients "
        "ask before each tool call by default, but that can be switched off in settings this "
        "audit cannot see, and agents you build yourself only ask if you implement it."
    ),
    fix=(
        "Declare the gate explicitly: list these tools under requireApproval (generic form) or "
        "permissions.ask (Claude Code), deny the ones the agent does not need, and in custom "
        "agents route these calls through a confirmation step."
    ),
)
def destructive_no_approval(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        if server.approval.auto_approve_all:
            continue  # covered by MCPA003
        risky = []
        for tool in server.tools:
            if server.approval.status(tool.name) != "unknown":
                continue
            cap = classify(tool)
            if cap is not None:
                risky.append((tool, cap))
        if not risky:
            continue
        risky.sort(key=lambda tc: -tc[1].severity)
        top_tool, top_cap = risky[0]
        listed = ", ".join(f"{t.name} ({c.category})" for t, c in risky[:8])
        if len(risky) > 8:
            listed += f", +{len(risky) - 8} more"
        yield spec.finding(
            server=server.name,
            tool=top_tool.name if len(risky) == 1 else None,
            severity=top_cap.severity.lower(),
            evidence=f"{len(risky)} tool(s) without a declared approval step: {listed}",
            location=top_tool.location,
        )


@rule(
    id="MCPA003",
    name="blanket-auto-approval",
    title="Every tool on this server is auto-approved",
    severity=Severity.HIGH,
    owasp=("LLM06",),
    why=(
        "A blanket allow covers tools you have not reviewed, including ones the server adds in "
        "a later version. One injected instruction is enough to run any of them."
    ),
    fix=(
        "Replace the wildcard with an explicit list of read-only tools "
        "(e.g. mcp__server__list_items instead of mcp__server or mcp__server__*), and avoid "
        "bypassPermissions outside throwaway sandboxes."
    ),
)
def blanket_auto_approval(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        policy = server.approval
        if not policy.auto_approve_all or policy.requires_approval_all:
            continue
        where = policy.where("*") or server.location
        covered = [
            (t.name, c.category)
            for t in server.tools
            if policy.status(t.name) == "auto" and (c := classify(t)) is not None
        ]
        if covered:
            names = ", ".join(f"{n} ({c})" for n, c in covered[:8])
            detail = f"; covers {len(covered)} side-effecting tool(s): {names}"
        elif server.tools:
            detail = "; no side-effecting tools in the supplied manifest"
        else:
            detail = "; no manifest supplied, so the covered tools are unknown"
        severity = spec.severity
        if any(c in ("payment", "exec") for _, c in covered):
            severity = Severity.CRITICAL
        elif server.tools and not covered:
            severity = Severity.LOW
        yield spec.finding(
            server=server.name,
            severity=severity,
            evidence=f"wildcard auto-approval at {where.pointer or where.file}{detail}",
            location=where,
        )


@rule(
    id="MCPA004",
    name="misleading-annotation",
    title="Tool annotation claims read-only but the tool looks side-effecting",
    severity=Severity.MEDIUM,
    owasp=("LLM06",),
    why=(
        "Clients may use readOnlyHint / destructiveHint to decide whether to ask the user. "
        "The MCP spec treats annotations as untrusted hints; a wrong hint can skip a prompt "
        "for a tool that changes data."
    ),
    fix=(
        "Fix the annotation on the server side (readOnlyHint: false, destructiveHint: true), "
        "and do not base approval decisions on annotations from servers you do not control."
    ),
)
def misleading_annotation(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for tool in server.tools:
            ann = tool.annotations
            cap = name_capability(tool)
            param = command_parameter(tool)
            reason = cap.reason if cap else (f"input '{param}' takes a command" if param else None)
            if reason is None:
                continue
            if ann.get("readOnlyHint") is True:
                claim = "readOnlyHint=true"
            elif (
                ann.get("destructiveHint") is False
                and cap
                and cap.category
                in (
                    "delete",
                    "payment",
                    "exec",
                )
            ):
                claim = "destructiveHint=false"
            else:
                continue
            yield spec.finding(
                server=server.name,
                tool=tool.name,
                evidence=f"{claim} but {reason}",
                location=tool.location.child("annotations"),
            )
