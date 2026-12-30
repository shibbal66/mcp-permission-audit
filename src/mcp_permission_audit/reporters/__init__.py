"""Output formats."""

from __future__ import annotations

from ..engine import AuditReport
from . import json_report, markdown, sarif, table

FORMATS = ("table", "json", "markdown", "sarif")


def render(report: AuditReport, fmt: str, *, colour: bool = False, compact: bool = False) -> str:
    if fmt == "table":
        return table.render(report, colour=colour, compact=compact)
    if fmt == "json":
        return json_report.render(report)
    if fmt == "markdown":
        return markdown.render(report)
    if fmt == "sarif":
        return sarif.render(report)
    raise ValueError(f"unknown format {fmt!r} (choose from {', '.join(FORMATS)})")
