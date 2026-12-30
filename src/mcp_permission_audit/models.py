"""Core data types shared by loaders, rules and reporters."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

PathPart = str | int


class Severity(enum.IntEnum):
    """Finding severity. Ordered so that comparisons work (LOW < CRITICAL)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc

    def lower(self) -> Severity:
        """One step less severe, never below LOW."""
        return Severity(max(self.value - 1, Severity.LOW.value))


@dataclass
class Location:
    """Where a finding lives: a file and a path inside the parsed document."""

    file: str | None = None
    path: tuple[PathPart, ...] = ()
    line: int | None = None

    @property
    def pointer(self) -> str:
        return ".".join(str(p) for p in self.path)

    def child(self, *parts: PathPart) -> Location:
        # A known line (set for manifest tools) is kept as the best anchor;
        # otherwise the engine resolves the line from the path.
        return Location(file=self.file, path=self.path + tuple(parts), line=self.line)

    def display(self) -> str:
        where = self.file or "<input>"
        if self.line:
            where = f"{where}:{self.line}"
        return f"{where} ({self.pointer})" if self.path else where


@dataclass
class ApprovalPolicy:
    """What the audited config says about human approval for a server's tools.

    ``auto_approved`` / ``requires_approval`` / ``denied`` hold tool names; the
    ``*_all`` flags mean the setting covers every tool on the server.
    ``evidence`` maps a tool name (or ``"*"``) to the config location that set it.
    """

    auto_approved: set[str] = field(default_factory=set)
    auto_approve_all: bool = False
    requires_approval: set[str] = field(default_factory=set)
    requires_approval_all: bool = False
    denied: set[str] = field(default_factory=set)
    evidence: dict[str, Location] = field(default_factory=dict)

    def status(self, tool: str) -> str:
        """Return ``denied``, ``required``, ``auto`` or ``unknown`` for a tool."""
        if tool in self.denied:
            return "denied"
        if tool in self.requires_approval or self.requires_approval_all:
            return "required"
        if tool in self.auto_approved or self.auto_approve_all:
            return "auto"
        return "unknown"

    def where(self, tool: str) -> Location | None:
        return self.evidence.get(tool) or self.evidence.get("*")


@dataclass
class Tool:
    """One tool as returned by an MCP server's ``tools/list``."""

    name: str
    description: str = ""
    title: str | None = None
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    location: Location = field(default_factory=Location)


@dataclass
class Server:
    """One MCP server entry from a client config (or a manifest-only stub)."""

    name: str
    transport: str = "unknown"  # stdio | http | sse | unknown
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    roots: list[str] = field(default_factory=list)
    client: str = "generic"
    approval: ApprovalPolicy = field(default_factory=ApprovalPolicy)
    tools: list[Tool] = field(default_factory=list)
    location: Location = field(default_factory=Location)
    from_config: bool = True

    @property
    def argv(self) -> list[str]:
        return ([self.command] if self.command else []) + list(self.args)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    server: str | None
    tool: str | None
    evidence: str
    why: str
    fix: str
    owasp: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    location: Location = field(default_factory=Location)

    @property
    def target(self) -> str:
        if self.server and self.tool:
            return f"{self.server}/{self.tool}"
        return self.server or self.tool or "-"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "server": self.server,
            "tool": self.tool,
            "evidence": self.evidence,
            "why": self.why,
            "fix": self.fix,
            "owasp": list(self.owasp),
            "cwe": list(self.cwe),
            "location": {
                "file": self.location.file,
                "path": self.location.pointer or None,
                "line": self.location.line,
            },
        }


@dataclass
class AuditContext:
    """Everything a rule can look at: servers (with tools) plus raw source text."""

    servers: list[Server] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)
    max_description_length: int = 1500

    def server(self, name: str) -> Server | None:
        for srv in self.servers:
            if srv.name == name:
                return srv
        return None

    @property
    def tool_count(self) -> int:
        return sum(len(s.tools) for s in self.servers)
