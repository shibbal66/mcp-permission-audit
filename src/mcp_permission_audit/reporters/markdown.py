"""Markdown report, e.g. for a pull request comment or a CI job summary."""

from __future__ import annotations

from .. import __version__
from ..engine import AuditReport
from ..registry import OWASP_LLM_2025


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(report: AuditReport) -> str:
    lines = [
        "# MCP permission audit",
        "",
        f"`mcp-audit {__version__}` scanned {len(report.files)} file(s), "
        f"{report.server_count} server(s) and {report.tool_count} tool(s).",
        "",
    ]
    if not report.findings:
        lines += [
            "No findings. This means none of the static checks matched; "
            "it does not prove the servers are safe.",
            "",
        ]
        return "\n".join(lines)

    counts = report.counts()
    lines += [
        "| Severity | Count |",
        "| --- | ---: |",
        *[f"| {label} | {n} |" for label, n in counts.items()],
        "",
        "| Severity | Rule | Target | Finding | Location |",
        "| --- | --- | --- | --- | --- |",
    ]
    for f in report.findings:
        loc = f.location.file or "-"
        if f.location.line:
            loc += f":{f.location.line}"
        lines.append(
            f"| {f.severity.label} | {f.rule_id} | `{_cell(f.target)}` | "
            f"{_cell(f.title)} | `{_cell(loc)}` |"
        )
    lines += ["", "## Details", ""]
    for i, f in enumerate(report.findings, 1):
        owasp = ", ".join(OWASP_LLM_2025[o] for o in f.owasp)
        lines += [
            f"### {i}. {f.rule_id} {f.title} ({f.severity.label})",
            "",
            f"- **Target:** `{f.target}`",
            f"- **Evidence:** {_cell(f.evidence)}",
            f"- **Where:** `{_cell(f.location.display())}`",
            f"- **Why it matters:** {f.why}",
            f"- **Fix:** {f.fix}",
            f"- **OWASP LLM Top 10:** {owasp or '-'}",
            "",
        ]
    return "\n".join(lines)
