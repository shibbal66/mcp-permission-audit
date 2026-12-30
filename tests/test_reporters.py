from __future__ import annotations

import json
import re

import pytest

from helpers import EXAMPLES, allow, ctx, server, tool
from mcp_permission_audit.engine import AuditReport, audit_paths, run_rules
from mcp_permission_audit.models import Severity
from mcp_permission_audit.registry import all_rules
from mcp_permission_audit.reporters import render, sarif

RISKY = EXAMPLES / "risky"


@pytest.fixture(scope="module")
def risky_report() -> AuditReport:
    return audit_paths(
        [str(RISKY / ".mcp.json"), str(RISKY / ".claude" / "settings.json")],
        [
            str(RISKY / "manifests" / n)
            for n in ("billing.tools.json", "notes-helper.tools.json", "mail.tools.json")
        ],
    )


def test_findings_sorted_by_severity(risky_report: AuditReport) -> None:
    severities = [f.severity for f in risky_report.findings]
    assert severities == sorted(severities, reverse=True)
    assert risky_report.max_severity() == Severity.CRITICAL


def test_fail_threshold(risky_report: AuditReport) -> None:
    assert risky_report.fails(Severity.CRITICAL)
    assert not risky_report.fails(None)
    empty = AuditReport(findings=[], rules=all_rules())
    assert not empty.fails(Severity.LOW)


def test_every_location_resolves_to_a_line(risky_report: AuditReport) -> None:
    assert all(f.location.file and f.location.line for f in risky_report.findings)


def test_no_secret_value_leaks_into_any_format(risky_report: AuditReport) -> None:
    raw = json.loads((RISKY / ".mcp.json").read_text())
    secrets = [v for s in raw["mcpServers"].values() for v in s.get("env", {}).values()]
    for fmt in ("table", "json", "markdown", "sarif"):
        out = render(risky_report, fmt)
        assert not any(secret in out for secret in secrets), fmt


def test_json_format(risky_report: AuditReport) -> None:
    data = json.loads(render(risky_report, "json"))
    assert data["tool"]["name"] == "mcp-permission-audit"
    assert sum(data["summary"].values()) == len(data["findings"])
    first = data["findings"][0]
    assert {"rule_id", "severity", "evidence", "why", "fix", "owasp", "location"} <= set(first)


def test_markdown_format(risky_report: AuditReport) -> None:
    md = render(risky_report, "markdown")
    assert md.startswith("# MCP permission audit")
    assert "| critical | MCPA001 |" in md and "LLM06:2025 Excessive Agency" in md


def test_table_format_plain_and_compact(risky_report: AuditReport) -> None:
    plain = render(risky_report, "table")
    assert "\033[" not in plain and "fix " in plain
    compact = render(risky_report, "table", compact=True)
    assert "fix " not in compact and len(compact.splitlines()) < len(plain.splitlines())
    assert "\033[" in render(risky_report, "table", colour=True)


def test_clean_table_states_the_limitation() -> None:
    out = render(run_rules(ctx(server("docs", tool("search_docs")))), "table")
    assert "No findings." in out and "does not prove" in out


def test_unknown_format() -> None:
    with pytest.raises(ValueError):
        render(AuditReport(findings=[], rules=[]), "xml")


# SARIF -------------------------------------------------------------------
def test_sarif_shape(risky_report: AuditReport) -> None:
    doc = json.loads(render(risky_report, "sarif"))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    [run] = doc["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "mcp-permission-audit" and driver["informationUri"].startswith(
        "https://"
    )
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == sorted(rule_ids) and len(rule_ids) == len(set(rule_ids))
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] and rule["help"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert re.fullmatch(r"\d+\.\d", rule["properties"]["security-severity"])
        assert "security" in rule["properties"]["tags"]
    assert len(run["results"]) == len(risky_report.findings)
    for result in run["results"]:
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"} and result["message"]["text"]
        [loc] = result["locations"]
        phys = loc["physicalLocation"]
        assert not phys["artifactLocation"]["uri"].startswith("/")
        assert phys["region"]["startLine"] >= 1
        assert len(result["partialFingerprints"]["mcpAuditFinding/v1"]) == 32


def test_sarif_levels_and_tags() -> None:
    c = ctx(
        server("billing", tool("refund_payment")), approvals=[allow("billing", "refund_payment")]
    )
    doc = sarif.build(run_rules(c))
    [result] = [r for r in doc["runs"][0]["results"] if r["ruleId"] == "MCPA001"]
    assert result["level"] == "error" and result["properties"]["security-severity"] == "9.5"
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert "owasp-llm-2025/LLM06" in rules["MCPA001"]["properties"]["tags"]
    assert "external/cwe/cwe-798" in rules["MCPA008"]["properties"]["tags"]


def test_sarif_fingerprints_are_stable(risky_report: AuditReport) -> None:
    first = sarif.build(risky_report)["runs"][0]["results"]
    second = sarif.build(risky_report)["runs"][0]["results"]
    assert [r["partialFingerprints"] for r in first] == [r["partialFingerprints"] for r in second]
