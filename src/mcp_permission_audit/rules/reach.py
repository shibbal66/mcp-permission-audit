"""Excessive agency: how far a server can reach (shell, filesystem, network)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..capabilities import command_parameter, tokenize, url_parameter
from ..launch import basename, docker_mounts, parse_launch
from ..models import AuditContext, Finding, Server, Severity
from ..registry import RuleSpec, rule

SHELL_NAME_TOKENS = {
    "exec",
    "execute",
    "shell",
    "bash",
    "sh",
    "powershell",
    "terminal",
    "eval",
    "spawn",
}
SHELL_PACKAGE_TOKENS = {"shell", "terminal", "bash", "exec", "cmd", "commander", "powershell"}
NETWORK_PACKAGE_TOKENS = {
    "fetch",
    "puppeteer",
    "playwright",
    "browser",
    "curl",
    "scrape",
    "scraper",
    "crawl",
    "crawler",
    "http",
    "web",
}

HOME_PATTERNS = [
    re.compile(
        r"^(~|\$HOME|\$\{HOME\}|\$\{userHome\}|%USERPROFILE%|\$env:USERPROFILE)[\\/]?$", re.I
    ),
    re.compile(r"^/(Users|home)/[^/\\]+/?$"),
    re.compile(r"^/root/?$"),
    re.compile(r"^[A-Za-z]:[\\/](Users|Documents and Settings)[\\/][^\\/]+[\\/]?$", re.I),
]
ROOT_PATTERN = re.compile(r"^(/|\\|[A-Za-z]:[\\/]?|/mnt/[a-z]/?)$", re.I)
SENSITIVE_PATTERN = re.compile(
    r"([\\/]\.(ssh|aws|gnupg|kube|docker|azure|netrc|git-credentials|password-store)\b|"
    r"[\\/]\.config[\\/](gcloud|gh)\b|^/etc(/|$)|^/var/run/docker\.sock$)",
    re.I,
)


def _package_tokens(server: Server) -> tuple[str, set[str]]:
    launches = parse_launch(server)
    label = launches[0].name if launches else basename(server.command)
    return label, set(tokenize(label))


@rule(
    id="MCPA005",
    name="shell-execution",
    title="Tool can run arbitrary shell commands",
    severity=Severity.HIGH,
    owasp=("LLM06",),
    cwe=("CWE-78",),
    why=(
        "Shell access turns any successful prompt injection into code execution on the host, "
        "with the user's files, credentials and network access."
    ),
    fix=(
        "Prefer purpose-built tools over a general shell. If a shell is required, run the server "
        "in a container or VM without your home directory, use a command allowlist, and require "
        "approval for every call."
    ),
)
def shell_execution(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for tool in server.tools:
            param = command_parameter(tool)
            tokens = set(tokenize(tool.name)) & SHELL_NAME_TOKENS
            if not param and not tokens:
                continue
            reason = (
                f"input '{param}' is a free-form command string"
                if param
                else f"name contains '{sorted(tokens)[0]}'"
            )
            yield spec.finding(
                server=server.name, tool=tool.name, evidence=reason, location=tool.location
            )
        if server.tools or not server.from_config:
            continue
        label, tokens = _package_tokens(server)
        hits = tokens & SHELL_PACKAGE_TOKENS
        if hits:
            yield spec.finding(
                server=server.name,
                severity=Severity.MEDIUM,
                evidence=(
                    f"package '{label}' suggests shell access (name contains '{sorted(hits)[0]}'); "
                    "supply its tools/list manifest for a precise check"
                ),
                location=server.location.child("args" if server.args else "command"),
            )


def _classify_path(value: str) -> tuple[Severity, str] | None:
    value = value.strip().strip("'\"")
    if value.startswith("-") and "=" in value:  # --root=/some/path
        value = value.split("=", 1)[1]
    if not value or value.startswith(("-", "http://", "https://")):
        return None
    if ROOT_PATTERN.match(value):
        return Severity.CRITICAL, "the filesystem root"
    if any(p.match(value) for p in HOME_PATTERNS):
        return Severity.HIGH, "a whole home directory"
    if SENSITIVE_PATTERN.search(value):
        return Severity.HIGH, "a credentials/system directory"
    return None


@rule(
    id="MCPA006",
    name="broad-filesystem-access",
    title="Server can reach an over-broad part of the filesystem",
    severity=Severity.HIGH,
    owasp=("LLM06", "LLM02"),
    why=(
        "Home directories hold SSH keys, cloud credentials, browser data and other projects. "
        "An agent tricked into reading or writing there can leak or damage far more than the "
        "task needed."
    ),
    fix=(
        "Grant only the project or data directory the task needs (e.g. ~/work/my-project or "
        "${workspaceFolder}), never / or ~, and never mount credential folders into containers."
    ),
)
def broad_filesystem(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        mounts = docker_mounts(server)
        mount_idx = {i for i, _ in mounts}
        # Raw "-v SRC:DST" args are replaced by their parsed SRC.
        candidates: list[tuple[str, tuple[str, int]]] = [
            (a, ("args", i)) for i, a in enumerate(server.args) if i not in mount_idx
        ]
        candidates += [(src, ("args", i)) for i, src in mounts]
        candidates += [(r, ("roots", i)) for i, r in enumerate(server.roots)]
        for value, (field, index) in candidates:
            result = _classify_path(value)
            if result is None:
                continue
            severity, what = result
            yield spec.finding(
                server=server.name,
                severity=severity,
                evidence=f"{field}[{index}] = {value!r} grants access to {what}",
                location=server.location.child(field),
            )


@rule(
    id="MCPA007",
    name="unrestricted-network-egress",
    title="Tool can send requests to arbitrary URLs",
    severity=Severity.MEDIUM,
    owasp=("LLM06", "LLM02"),
    why=(
        "A tool that fetches any URL is an exfiltration channel (data can be put in the URL) and "
        "an SSRF path into internal services such as cloud metadata endpoints."
    ),
    fix=(
        "Restrict destinations: an enum or pattern on the URL input, an allowlist enforced by the "
        "server or an egress proxy, and block private/link-local ranges (169.254.169.254, "
        "10.0.0.0/8, localhost)."
    ),
)
def network_egress(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for tool in server.tools:
            param = url_parameter(tool)
            if param:
                yield spec.finding(
                    server=server.name,
                    tool=tool.name,
                    evidence=f"input '{param}' accepts any URL (no enum/pattern restriction)",
                    location=tool.location,
                )
        args = server.args
        for i, arg in enumerate(args):
            if arg in ("--network=host", "--net=host") or (
                arg in ("--network", "--net") and i + 1 < len(args) and args[i + 1] == "host"
            ):
                yield spec.finding(
                    server=server.name,
                    evidence="container runs with host networking (--network host)",
                    fix="Drop --network host; use the default bridge network or --network none.",
                    location=server.location.child("args"),
                )
        if server.tools or not server.from_config:
            continue
        label, tokens = _package_tokens(server)
        hits = tokens & NETWORK_PACKAGE_TOKENS
        if hits:
            yield spec.finding(
                server=server.name,
                severity=Severity.LOW,
                evidence=(
                    f"package '{label}' suggests web access (name contains '{sorted(hits)[0]}'); "
                    "supply its tools/list manifest for a precise check"
                ),
                location=server.location.child("args" if server.args else "command"),
            )
