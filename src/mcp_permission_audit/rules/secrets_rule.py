"""Plaintext credentials in client configs."""

from __future__ import annotations

from collections.abc import Iterator

from ..models import AuditContext, Finding, Severity
from ..registry import RuleSpec, rule
from ..secrets import SecretHit, scan_args, scan_value


def _severity(hit: SecretHit) -> Severity:
    return Severity.HIGH if hit.known_format or "URL" in hit.kind else Severity.MEDIUM


@rule(
    id="MCPA008",
    name="plaintext-secret",
    title="Plaintext secret in MCP config",
    severity=Severity.HIGH,
    owasp=("LLM02",),
    cwe=("CWE-798",),
    why=(
        "Config files get committed, synced, pasted into tickets and read by other tools "
        "(including agents with filesystem access). A token here is a token for anyone who can "
        "read the file."
    ),
    fix=(
        "Move the value out of the file: use your client's variable substitution where it has "
        "one (for example ${input:...} or envFile in VS Code, ${VAR} expansion in Claude Code "
        ".mcp.json), or a wrapper that reads it from a secret manager. Then rotate the exposed "
        "value and scope the replacement to the minimum permissions."
    ),
)
def plaintext_secret(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for key, value in server.env.items():
            hit = scan_value(value, key)
            if hit:
                yield spec.finding(
                    server=server.name,
                    severity=_severity(hit),
                    evidence=f"env.{key} = {hit.masked} [{hit.kind}]",
                    location=server.location.child("env", key),
                )
        for key, value in server.headers.items():
            hit = scan_value(value, key)
            if hit:
                yield spec.finding(
                    server=server.name,
                    severity=_severity(hit),
                    evidence=f"headers.{key} = {hit.masked} [{hit.kind}]",
                    location=server.location.child("headers", key),
                )
        for index, hit in scan_args(server.args):
            yield spec.finding(
                server=server.name,
                severity=_severity(hit),
                evidence=f"args[{index}] contains {hit.masked} [{hit.kind}]",
                location=server.location.child("args"),
            )
        if server.url:
            hit = scan_value(server.url, "url")
            if hit:
                yield spec.finding(
                    server=server.name,
                    severity=_severity(hit),
                    evidence=f"url contains {hit.masked} [{hit.kind}]",
                    location=server.location.child("url"),
                )
