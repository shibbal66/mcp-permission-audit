from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from helpers import EXAMPLES, REPO, fake_token, write_json
from mcp_permission_audit import __version__
from mcp_permission_audit.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main

RISKY = EXAMPLES / "risky"
CLEAN = EXAMPLES / "clean"
RISKY_MANIFESTS = [
    f"-m{RISKY / 'manifests' / n}"
    for n in ("billing.tools.json", "notes-helper.tools.json", "mail.tools.json")
]
RISKY_ARGS = [str(RISKY / ".mcp.json"), str(RISKY / ".claude" / "settings.json"), *RISKY_MANIFESTS]
CLEAN_ARGS = [
    str(CLEAN / "mcp.json"),
    "-m",
    str(CLEAN / "manifests" / "files.tools.json"),
    "-m",
    str(CLEAN / "manifests" / "tickets.tools.json"),
]


def test_risky_example_fails_by_default(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(RISKY_ARGS) == EXIT_FINDINGS
    assert "MCPA001" in capsys.readouterr().out


def test_clean_example_passes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(CLEAN_ARGS) == EXIT_OK
    assert "No findings." in capsys.readouterr().out


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [("critical", EXIT_FINDINGS), ("never", EXIT_OK)],
)
def test_fail_on(fail_on: str, expected: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*RISKY_ARGS, "--fail-on", fail_on]) == expected


def test_fail_on_respects_threshold(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # only a medium finding (unpinned package)
    cfg = write_json(
        tmp_path, "mcp.json", {"mcpServers": {"s": {"command": "npx", "args": ["-y", "pkg"]}}}
    )
    assert main([cfg]) == EXIT_OK  # default --fail-on high
    assert main([cfg, "--fail-on", "medium"]) == EXIT_FINDINGS
    assert main([cfg, "--min-severity", "high", "--fail-on", "low"]) == EXIT_OK


def test_disable_rule(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    token = fake_token("ghp_", 36)
    cfg = write_json(
        tmp_path,
        "mcp.json",
        {"mcpServers": {"s": {"command": "x", "env": {"GITHUB_TOKEN": token}}}},
    )
    assert main([cfg]) == EXIT_FINDINGS
    assert main([cfg, "--disable", "mcpa008"]) == EXIT_OK
    assert main([cfg, "--disable", "MCPA999"]) == EXIT_ERROR


@pytest.mark.parametrize("fmt", ["json", "sarif", "markdown"])
def test_output_file(fmt: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / f"report.{fmt}"
    assert main([*RISKY_ARGS, "-f", fmt, "-o", str(out)]) == EXIT_FINDINGS
    assert capsys.readouterr().out == ""
    text = out.read_text()
    if fmt != "markdown":
        json.loads(text)


def test_input_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "missing.json")]) == EXIT_ERROR
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert main([str(bad)]) == EXIT_ERROR
    assert "invalid JSON" in capsys.readouterr().err


def test_no_paths_discovers_project_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main([]) == EXIT_ERROR
    assert "no PATH given" in capsys.readouterr().err
    write_json(
        tmp_path,
        ".mcp.json",
        {"mcpServers": {"s": {"type": "http", "url": "http://mcp.example.com"}}},
    )
    assert main(["-f", "json"]) == EXIT_FINDINGS
    assert json.loads(capsys.readouterr().out)["scanned"]["files"] == [".mcp.json"]


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-rules"]) == EXIT_OK
    out = capsys.readouterr().out
    assert all(f"MCPA{n:03d}" in out for n in range(1, 15))
    assert "LLM01: LLM01:2025 Prompt Injection" in out


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and __version__ in capsys.readouterr().out


def test_usage_error_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--fail-on", "sometimes"])
    assert exc.value.code == EXIT_ERROR


def test_console_entry_point_subprocess() -> None:
    env = {**os.environ, "NO_COLOR": "1"}
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_permission_audit", *CLEAN_ARGS],
        capture_output=True,
        text=True,
        cwd=REPO,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "No findings." in proc.stdout
