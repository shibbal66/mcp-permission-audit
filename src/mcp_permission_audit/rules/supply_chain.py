"""Supply chain and transport: what code runs, and how it is reached."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from ..launch import parse_launch, shell_script
from ..models import AuditContext, Finding, Severity
from ..registry import RuleSpec, rule

PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\biex\b", re.I
)

PIN_EXAMPLE = {
    "npm": "npx -y {name}@<exact-version>",
    "pypi": "uvx {name}@<exact-version>  (or --from '{name}==<exact-version>')",
    "container": "{name}@sha256:<digest>  (or at least an immutable version tag)",
    "git": "{name}#<40-char commit sha>",
}


@rule(
    id="MCPA009",
    name="unpinned-package",
    title="Server is launched from an unpinned package",
    severity=Severity.MEDIUM,
    owasp=("LLM03",),
    cwe=("CWE-494",),
    why=(
        "npx/uvx/docker fetch whatever the registry serves at launch time. A compromised or "
        "hijacked release (or a new version that changes tool descriptions) reaches your agent "
        "on the next restart, with no review step."
    ),
    fix="Pin an exact version (or digest) and update it deliberately after reviewing the change.",
)
def unpinned_package(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for launch in parse_launch(server):
            status = launch.pin_status
            if status == "pinned":
                continue
            described = {
                "none": "no version",
                "range": f"version range '{launch.version}'",
                "tag": f"mutable tag '{launch.version}'",
            }[status]
            example = PIN_EXAMPLE[launch.ecosystem].format(name=launch.name)
            yield spec.finding(
                server=server.name,
                severity=Severity.LOW if status == "range" else spec.severity,
                evidence=f"{launch.ecosystem} '{launch.spec}' runs with {described}",
                fix=f"{spec.fix} For example: {example}",
                location=server.location.child("args"),
            )
        script = shell_script(server)
        if script and PIPE_TO_SHELL.search(script[1]):
            yield spec.finding(
                server=server.name,
                severity=Severity.HIGH,
                title="Server launch downloads a script and pipes it to a shell",
                evidence=f"args[{script[0]}] = {script[1][:120]!r}",
                fix=(
                    "Install a reviewed, pinned release once and launch the installed binary; "
                    "never execute a remote script on every agent start."
                ),
                location=server.location.child("args"),
            )


def _is_local(host: str) -> bool:
    if host in ("localhost", "0.0.0.0") or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_private(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return host.endswith((".local", ".internal", ".lan"))


@rule(
    id="MCPA010",
    name="remote-server-plain-http",
    title="Remote MCP server over plain HTTP",
    severity=Severity.HIGH,
    owasp=("LLM02", "LLM03"),
    cwe=("CWE-319",),
    why=(
        "Without TLS, anyone on the network path can read the auth headers and tool results, "
        "and can rewrite tool descriptions or results to inject instructions into the agent."
    ),
    fix="Use https:// for every non-local MCP server (and check the certificate is validated).",
)
def plain_http(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        targets: list[tuple[str, tuple[str, ...]]] = []
        if server.url:
            targets.append((server.url, ("url",)))
        targets += [(a, ("args",)) for a in server.args if a.lower().startswith("http://")]
        for url, path in targets:
            parts = urlsplit(url)
            if parts.scheme.lower() != "http" or not parts.hostname:
                continue
            host = parts.hostname.lower()
            if _is_local(host):
                continue
            private = _is_private(host)
            yield spec.finding(
                server=server.name,
                severity=Severity.MEDIUM if private else spec.severity,
                evidence=f"{path[0]} uses http://{host}"
                + (" (private network)" if private else ""),
                location=server.location.child(*path),
            )
