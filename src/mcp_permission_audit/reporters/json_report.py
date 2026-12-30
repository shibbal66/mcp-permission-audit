"""Machine-readable JSON report."""

from __future__ import annotations

import json

from .. import __version__
from ..engine import AuditReport


def render(report: AuditReport) -> str:
    payload = {
        "tool": {"name": "mcp-permission-audit", "version": __version__},
        "scanned": {
            "files": report.files,
            "servers": report.server_count,
            "tools": report.tool_count,
            "rules": [r.id for r in report.rules],
        },
        "summary": report.counts(),
        "findings": [f.to_dict() for f in report.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
