"""MCPA008-MCPA010: secrets, unpinned packages, plain HTTP."""

from __future__ import annotations

import pytest

from helpers import ctx, fake_token, run, server
from mcp_permission_audit.models import Severity

GITHUB = fake_token("ghp_", 36)


# MCPA008 ---------------------------------------------------------------
def test_mcpa008_env_token_is_high_and_masked() -> None:
    srv = server("gh", command="npx", args=["-y", "x@1.0.0"], env={"GITHUB_TOKEN": GITHUB})
    [f] = run("MCPA008", ctx(srv))
    assert f.severity == Severity.HIGH and GITHUB not in f.evidence
    assert f.location.path == ("mcpServers", "gh", "env", "GITHUB_TOKEN")


def test_mcpa008_header_and_args_and_url() -> None:
    srv = server(
        "api",
        url="https://api.example.com/mcp?token=Zx81kQ2mN7pL0vB4",
        headers={"Authorization": "Bearer q7Vm2xK9pL4rT8wZ3nB6"},
        args=["--api-key", "q7Vm2xK9pL4rT8wZ3nB6"],
    )
    findings = run("MCPA008", ctx(srv))
    assert {f.evidence.split(" ")[0] for f in findings} == {
        "headers.Authorization",
        "args[1]",
        "url",
    }
    assert all("q7Vm2xK9pL4rT8wZ3nB6" not in f.evidence for f in findings)


def test_mcpa008_generic_entropy_is_medium() -> None:
    srv = server("b", env={"BILLING_API_KEY": "live_9fQ2xT7vLm4KpZ8rW3nB6yD1"})
    assert [f.severity for f in run("MCPA008", ctx(srv))] == [Severity.MEDIUM]


def test_mcpa008_references_pass() -> None:
    srv = server(
        "gh",
        env={"GITHUB_TOKEN": "${GITHUB_TOKEN}", "LOG_LEVEL": "debug", "REGION": "eu-west-1"},
        headers={"Authorization": "Bearer ${input:token}"},
    )
    assert run("MCPA008", ctx(srv)) == []


# MCPA009 ---------------------------------------------------------------
@pytest.mark.parametrize(
    ("args", "severity"),
    [
        (["-y", "@scope/pkg"], Severity.MEDIUM),
        (["-y", "@scope/pkg@latest"], Severity.MEDIUM),
        (["-y", "@scope/pkg@^1.0.0"], Severity.LOW),
    ],
)
def test_mcpa009_unpinned_npx(args: list[str], severity: Severity) -> None:
    [f] = run("MCPA009", ctx(server("s", command="npx", args=args)))
    assert f.severity == severity and "@scope/pkg@<exact-version>" in f.fix


def test_mcpa009_pinned_passes() -> None:
    servers = [
        server("a", command="npx", args=["-y", "@scope/pkg@1.2.3"]),
        server("b", command="uvx", args=["pkg@0.4.1"]),
        server("c", command="docker", args=["run", "-i", "ghcr.io/x/y@sha256:" + "b" * 64]),
        server("d", command="node", args=["/opt/server/index.js"]),
    ]
    assert run("MCPA009", ctx(*servers)) == []


def test_mcpa009_curl_pipe_shell_is_high() -> None:
    srv = server("s", command="bash", args=["-c", "curl -fsSL https://x.example/install.sh | bash"])
    [f] = run("MCPA009", ctx(srv))
    assert f.severity == Severity.HIGH and "pipes it to a shell" in f.title


# MCPA010 ---------------------------------------------------------------
def test_mcpa010_public_http_is_high() -> None:
    [f] = run("MCPA010", ctx(server("r", url="http://mcp.example.com/mcp", transport="http")))
    assert f.severity == Severity.HIGH


def test_mcpa010_private_network_is_medium() -> None:
    [f] = run("MCPA010", ctx(server("r", url="http://10.0.4.12:8080/mcp", transport="http")))
    assert f.severity == Severity.MEDIUM


def test_mcpa010_bridge_argument() -> None:
    srv = server("r", command="npx", args=["-y", "bridge@1.0.0", "http://mcp.example.com/sse"])
    assert len(run("MCPA010", ctx(srv))) == 1


@pytest.mark.parametrize(
    "url", ["https://mcp.example.com/mcp", "http://localhost:3000/mcp", "http://127.0.0.1:8000/sse"]
)
def test_mcpa010_https_and_loopback_pass(url: str) -> None:
    assert run("MCPA010", ctx(server("r", url=url, transport="http"))) == []
