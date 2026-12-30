from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from helpers import server, write_json
from mcp_permission_audit.cli import main
from mcp_permission_audit.live import LiveError, fetch_tools

FAKE = str(Path(__file__).parent / "fixtures" / "fake_mcp_server.py")


def fake(mode: str = "ok"):
    return server("fake", command=sys.executable, args=[FAKE], env={"FAKE_MCP_MODE": mode})


def test_fetch_tools_follows_pagination() -> None:
    tools = fetch_tools(fake(), timeout=10)
    assert [t["name"] for t in tools] == ["delete_record", "lookup"]


def test_crash_reports_stderr() -> None:
    with pytest.raises(LiveError, match="boom: missing configuration"):
        fetch_tools(fake("crash"), timeout=10)


def test_timeout() -> None:
    with pytest.raises(LiveError, match="timed out"):
        fetch_tools(fake("silent"), timeout=0.5)


def test_remote_servers_are_never_fetched() -> None:
    with pytest.raises(LiveError, match="only local stdio"):
        fetch_tools(server("r", url="https://x.example/mcp", transport="http"))


def test_cli_live_audits_fetched_tools(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = write_json(
        tmp_path,
        "mcp.json",
        {"mcpServers": {"fake": {"command": sys.executable, "args": [FAKE]}}},
    )
    saved = tmp_path / "manifests"
    code = main(
        [cfg, "--live", "--live-timeout", "10", "--save-manifests", str(saved), "-f", "json"]
    )
    out = json.loads(capsys.readouterr().out)
    rules = {f["rule_id"] for f in out["findings"]}
    assert {"MCPA002", "MCPA011"} <= rules
    assert code == 1  # MCPA011 is high
    manifest = json.loads((saved / "fake.tools.json").read_text())
    assert manifest["server"] == "fake" and len(manifest["tools"]) == 2


def test_cli_without_live_does_not_start_servers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = tmp_path / "started"
    script = tmp_path / "server.py"
    script.write_text(f"open({str(marker)!r}, 'w').close()\n")
    cfg = write_json(
        tmp_path,
        "mcp.json",
        {"mcpServers": {"s": {"command": sys.executable, "args": [str(script)]}}},
    )
    main([cfg, "-f", "json"])
    capsys.readouterr()
    assert not marker.exists()
