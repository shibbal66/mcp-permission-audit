"""Run rules over an :class:`AuditContext` and collect a report."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from .inputs import load_context
from .models import AuditContext, Finding, Severity
from .registry import RuleSpec, all_rules
from .sources import locate_line


@dataclass
class AuditReport:
    findings: list[Finding]
    rules: list[RuleSpec]
    files: list[str] = field(default_factory=list)
    server_count: int = 0
    tool_count: int = 0

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s.label: c.get(s, 0) for s in sorted(Severity, reverse=True)}

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def fails(self, threshold: Severity | None) -> bool:
        """True if any finding is at or above ``threshold`` (``None`` = never fail)."""
        top = self.max_severity()
        return threshold is not None and top is not None and top >= threshold


def _resolve_lines(findings: Iterable[Finding], ctx: AuditContext) -> None:
    for f in findings:
        loc = f.location
        if loc.line is None and loc.file in ctx.sources and loc.path:
            loc.line = locate_line(ctx.sources[loc.file], loc.path)


def run_rules(
    ctx: AuditContext,
    *,
    disabled: Sequence[str] = (),
    min_severity: Severity = Severity.LOW,
) -> AuditReport:
    disabled_set = {d.upper() for d in disabled}
    rules = [r for r in all_rules() if r.id not in disabled_set]
    findings: list[Finding] = []
    seen: set[tuple[object, ...]] = set()
    for spec in rules:
        for finding in spec.func(ctx):
            key = (
                finding.rule_id,
                finding.server,
                finding.tool,
                finding.evidence,
                finding.location.file,
            )
            if key in seen or finding.severity < min_severity:
                continue
            seen.add(key)
            findings.append(finding)
    _resolve_lines(findings, ctx)
    findings.sort(key=lambda f: (-f.severity, f.rule_id, f.server or "", f.tool or "", f.evidence))
    return AuditReport(
        findings=findings,
        rules=rules,
        files=list(ctx.sources),
        server_count=len({s.name for s in ctx.servers}),
        tool_count=ctx.tool_count,
    )


def audit_paths(
    paths: Sequence[str],
    manifests: Iterable[str] = (),
    *,
    disabled: Sequence[str] = (),
    min_severity: Severity = Severity.LOW,
    max_description_length: int = 1500,
) -> AuditReport:
    """Library entry point: audit config/manifest files and return the report.

    >>> report = audit_paths(["examples/risky/claude_desktop_config.json"])  # doctest: +SKIP
    >>> report.fails(Severity.HIGH)  # doctest: +SKIP
    True
    """
    ctx = load_context(paths, manifests, max_description_length=max_description_length)
    return run_rules(ctx, disabled=disabled, min_severity=min_severity)
