"""SARIF 2.1.0 output for GitHub code scanning and other SARIF viewers."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .. import __version__
from ..engine import AuditReport
from ..models import Finding, Severity
from ..registry import OWASP_LLM_2025, RuleSpec

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/shibbal66/mcp-permission-audit"

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
# GitHub maps security-severity to critical (>=9.0), high (7.0-8.9),
# medium (4.0-6.9) and low (0.1-3.9).
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def _uri(path: str | None) -> str:
    if not path:
        return "unknown"
    p = Path(path)
    if p.is_absolute():
        try:
            return p.relative_to(Path.cwd()).as_posix()
        except ValueError:
            return p.as_uri()
    return Path(os.path.normpath(path)).as_posix()


def _tags(spec: RuleSpec) -> list[str]:
    tags = ["security", *(f"owasp-llm-2025/{o}" for o in spec.owasp)]
    tags += [f"external/cwe/{c.lower()}" for c in spec.cwe]
    return tags


def _rule(spec: RuleSpec) -> dict[str, Any]:
    owasp = ", ".join(OWASP_LLM_2025[o] for o in spec.owasp)
    return {
        "id": spec.id,
        "name": spec.name,
        "shortDescription": {"text": spec.title},
        "fullDescription": {"text": spec.why},
        "help": {
            "text": f"{spec.why}\n\nFix: {spec.fix}\n\nOWASP: {owasp}",
            "markdown": f"{spec.why}\n\n**Fix:** {spec.fix}\n\n**OWASP:** {owasp}",
        },
        "helpUri": f"{INFO_URI}#rules",
        "defaultConfiguration": {"level": LEVEL[spec.severity]},
        "properties": {
            "tags": _tags(spec),
            "precision": "medium",
            "security-severity": SECURITY_SEVERITY[spec.severity],
        },
    }


def _fingerprint(f: Finding) -> str:
    raw = "|".join([f.rule_id, f.server or "", f.tool or "", f.evidence, f.location.pointer])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _result(f: Finding, index: dict[str, int]) -> dict[str, Any]:
    physical: dict[str, Any] = {"artifactLocation": {"uri": _uri(f.location.file)}}
    if f.location.line:
        physical["region"] = {"startLine": f.location.line}
    location: dict[str, Any] = {"physicalLocation": physical}
    if f.location.pointer:
        location["logicalLocations"] = [{"fullyQualifiedName": f.location.pointer}]
    return {
        "ruleId": f.rule_id,
        "ruleIndex": index[f.rule_id],
        "level": LEVEL[f.severity],
        "message": {"text": f"{f.title} [{f.target}]: {f.evidence}. Fix: {f.fix}"},
        "locations": [location],
        "partialFingerprints": {"mcpAuditFinding/v1": _fingerprint(f)},
        "properties": {
            "severity": f.severity.label,
            "security-severity": SECURITY_SEVERITY[f.severity],
            "server": f.server,
            "tool": f.tool,
        },
    }


def build(report: AuditReport) -> dict[str, Any]:
    rules = [_rule(spec) for spec in report.rules]
    index = {spec.id: i for i, spec in enumerate(report.rules)}
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-permission-audit",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "results": [_result(f, index) for f in report.findings],
            }
        ],
    }


def render(report: AuditReport) -> str:
    return json.dumps(build(report), indent=2, ensure_ascii=False) + "\n"
