"""MCPA005-MCPA007: shell, filesystem and network reach."""

from __future__ import annotations

import pytest

from helpers import ctx, run, server, tool
from mcp_permission_audit.models import Severity


# MCPA005 ---------------------------------------------------------------
def test_mcpa005_command_parameter() -> None:
    t = tool("helper", props={"cmd": {"type": "string"}})
    [f] = run("MCPA005", ctx(server("ops", t)))
    assert f.tool == "helper" and "'cmd'" in f.evidence


def test_mcpa005_shell_name() -> None:
    assert len(run("MCPA005", ctx(server("ops", tool("run_shell"))))) == 1


def test_mcpa005_package_heuristic_only_without_manifest() -> None:
    srv = server("term", command="npx", args=["-y", "@example/terminal-mcp@1.0.0"])
    [f] = run("MCPA005", ctx(srv))
    assert f.severity == Severity.MEDIUM and "terminal" in f.evidence
    srv.tools.append(tool("list_sessions"))
    assert run("MCPA005", ctx(srv)) == []


def test_mcpa005_negative() -> None:
    safe = tool("run_report", props={"report_id": {"type": "string"}})
    assert run("MCPA005", ctx(server("reports", safe))) == []


# MCPA006 ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("arg", "severity"),
    [
        ("/", Severity.CRITICAL),
        ("C:\\", Severity.CRITICAL),
        ("~", Severity.HIGH),
        ("${userHome}", Severity.HIGH),
        ("/Users/alex", Severity.HIGH),
        ("/home/alex/", Severity.HIGH),
        ("C:\\Users\\alex", Severity.HIGH),
        ("/home/alex/.ssh", Severity.HIGH),
        ("--root=/", Severity.CRITICAL),
    ],
)
def test_mcpa006_broad_paths(arg: str, severity: Severity) -> None:
    srv = server("fs", command="npx", args=["-y", "fs-mcp@1.0.0", arg])
    [f] = run("MCPA006", ctx(srv))
    assert f.severity == severity


@pytest.mark.parametrize(
    "arg", ["/Users/alex/projects/app", "${workspaceFolder}", "./data", "/srv/agent/reports"]
)
def test_mcpa006_narrow_paths_pass(arg: str) -> None:
    srv = server("fs", command="npx", args=["-y", "fs-mcp@1.0.0", arg])
    assert run("MCPA006", ctx(srv)) == []


def test_mcpa006_roots_and_docker_mounts() -> None:
    generic = server("fs", command="fs-mcp", roots=["~"])
    docker = server("d", command="docker", args=["run", "-i", "-v", "/:/host:ro", "img:1.0"])
    narrow = server("n", command="docker", args=["run", "-v", "/srv/data:/data", "img:1.0"])
    assert len(run("MCPA006", ctx(generic))) == 1
    [f] = run("MCPA006", ctx(docker))
    assert f.severity == Severity.CRITICAL and "'/'" in f.evidence
    assert run("MCPA006", ctx(narrow)) == []


# MCPA007 ---------------------------------------------------------------
def test_mcpa007_free_url_input() -> None:
    [f] = run("MCPA007", ctx(server("web", tool("fetch", props={"url": {"type": "string"}}))))
    assert f.tool == "fetch"


def test_mcpa007_restricted_url_passes() -> None:
    t = tool("fetch_doc", props={"url": {"type": "string", "enum": ["https://docs.example.com"]}})
    assert run("MCPA007", ctx(server("web", t))) == []


def test_mcpa007_docker_host_network() -> None:
    srv = server("d", command="docker", args=["run", "--network", "host", "img:1.0"])
    assert "host networking" in run("MCPA007", ctx(srv))[0].evidence


def test_mcpa007_package_heuristic_is_low() -> None:
    srv = server("f", command="uvx", args=["mcp-server-fetch@1.0.0"])
    [f] = run("MCPA007", ctx(srv))
    assert f.severity == Severity.LOW
