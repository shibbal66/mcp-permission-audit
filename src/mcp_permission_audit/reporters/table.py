"""Human-readable terminal output: a findings table with evidence and fix."""

from __future__ import annotations

import textwrap

from .. import __version__
from ..engine import AuditReport
from ..models import Severity

COLOURS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
DIM, RESET = "\033[2m", "\033[0m"
WIDTH = 100


def _paint(text: str, code: str, colour: bool) -> str:
    return f"{code}{text}{RESET}" if colour else text


def _wrap(label: str, text: str, colour: bool) -> list[str]:
    indent = " " * 4
    head = f"{indent}{label:<9}"
    lines = textwrap.wrap(
        text,
        width=WIDTH,
        initial_indent=head,
        subsequent_indent=indent + " " * 9,
        break_long_words=True,
        break_on_hyphens=False,
    )
    if colour and lines:
        lines[0] = lines[0].replace(label, _paint(label, DIM, True), 1)
    return lines


def render(report: AuditReport, *, colour: bool = False, compact: bool = False) -> str:
    out: list[str] = []
    out.append(
        f"mcp-audit {__version__}: {len(report.files)} file(s), "
        f"{report.server_count} server(s), {report.tool_count} tool(s), "
        f"{len(report.rules)} rules"
    )
    out.append("")
    if not report.findings:
        out.append("No findings.")
        out.append(
            "A clean result means none of these static checks matched; it does not prove "
            "the servers are safe."
        )
        return "\n".join(out) + "\n"

    target_w = min(34, max(len("TARGET"), *(len(f.target) for f in report.findings)))
    header = f"{'SEVERITY':<9} {'RULE':<8} {'TARGET':<{target_w}} FINDING"
    out.append(_paint(header, "\033[1m", colour))
    for f in report.findings:
        target = f.target if len(f.target) <= target_w else f.target[: target_w - 1] + "…"
        sev = f"{f.severity.label:<9}"
        out.append(
            f"{_paint(sev, COLOURS[f.severity], colour)} {f.rule_id:<8} "
            f"{target:<{target_w}} {f.title}"
        )
        if compact:
            continue
        out.extend(_wrap("evidence", f.evidence, colour))
        out.extend(_wrap("where", f.location.display(), colour))
        out.extend(_wrap("fix", f.fix, colour))
        out.append("")

    counts = report.counts()
    summary = ", ".join(f"{n} {label}" for label, n in counts.items() if n)
    if compact:
        out.append("")
    out.append(f"{len(report.findings)} finding(s): {summary}")
    return "\n".join(out) + "\n"
