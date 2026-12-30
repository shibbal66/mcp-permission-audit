from __future__ import annotations

from pathlib import Path

import pytest

from helpers import write_json
from mcp_permission_audit.config_loader import detect_client
from mcp_permission_audit.inputs import discover, load_context, parse_manifest_arg
from mcp_permission_audit.manifest_loader import server_name_for
from mcp_permission_audit.sources import InputError, locate_line, strip_jsonc

STDIO = {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"A": "b"}}


def test_claude_desktop(tmp_path: Path) -> None:
    path = write_json(tmp_path, "claude_desktop_config.json", {"mcpServers": {"fs": STDIO}})
    srv = load_context([path]).servers[0]
    assert (srv.name, srv.transport, srv.command, srv.client) == (
        "fs",
        "stdio",
        "npx",
        "claude-desktop",
    )
    assert srv.args == ["-y", "pkg@1.0.0"] and srv.env == {"A": "b"}


def test_claude_code_project_and_permissions(tmp_path: Path) -> None:
    mcp = write_json(
        tmp_path,
        ".mcp.json",
        {"mcpServers": {"gh": STDIO, "api": {"type": "http", "url": "https://x.example/mcp"}}},
    )
    settings = write_json(
        tmp_path,
        ".claude/settings.json",
        {
            "permissions": {
                "allow": ["mcp__gh__create_issue", "Bash(ls)"],
                "ask": ["mcp__gh__delete_repo"],
                "deny": ["mcp__api"],
            }
        },
    )
    ctx = load_context([mcp, settings])
    gh, api = ctx.servers
    assert gh.client == "claude-code" and api.transport == "http"
    assert gh.approval.status("create_issue") == "auto"
    assert gh.approval.status("delete_repo") == "required"
    assert gh.approval.status("other") == "unknown"
    assert gh.approval.where("create_issue").path == (
        "permissions",
        "allow",
        "mcp__gh__create_issue",
    )


def test_bypass_permissions_applies_to_all_servers(tmp_path: Path) -> None:
    mcp = write_json(tmp_path, ".mcp.json", {"mcpServers": {"a": STDIO, "b": STDIO}})
    settings = write_json(
        tmp_path, ".claude/settings.json", {"permissions": {"defaultMode": "bypassPermissions"}}
    )
    ctx = load_context([mcp, settings])
    assert all(s.approval.auto_approve_all for s in ctx.servers)


def test_claude_user_config_projects(tmp_path: Path) -> None:
    data = {
        "mcpServers": {"global": STDIO},
        "projects": {"/w/app": {"mcpServers": {"local": STDIO}}},
    }
    ctx = load_context([write_json(tmp_path, ".claude.json", data)])
    assert [s.name for s in ctx.servers] == ["global", "local"]
    assert ctx.servers[1].location.path == ("projects", "/w/app", "mcpServers", "local")


def test_vscode_jsonc_with_comments(tmp_path: Path) -> None:
    text = """{
  // VS Code allows comments
  "servers": {
    "remote": {"type": "sse", "url": "https://x.example/sse",
               "headers": {"Authorization": "Bearer ${input:tok}"}},
    /* block comment */
    "local": {"type": "stdio", "command": "uvx", "args": ["thing@1.0.0"],},
  },
  "inputs": []
}"""
    path = tmp_path / ".vscode" / "mcp.json"
    path.parent.mkdir()
    path.write_text(text)
    ctx = load_context([str(path)])
    remote, local = ctx.servers
    assert remote.transport == "sse" and remote.headers["Authorization"].startswith("Bearer")
    assert local.transport == "stdio" and remote.client == "vscode"


def test_vscode_settings_json(tmp_path: Path) -> None:
    path = write_json(
        tmp_path, "settings.json", {"editor.fontSize": 12, "mcp": {"servers": {"x": STDIO}}}
    )
    assert load_context([path]).servers[0].location.path == ("mcp", "servers", "x")


def test_cline_auto_approve_and_zed(tmp_path: Path) -> None:
    cline = write_json(
        tmp_path,
        "cline_mcp_settings.json",
        {"mcpServers": {"x": {**STDIO, "autoApprove": ["write_file"]}}},
    )
    zed = write_json(
        tmp_path,
        "zed.json",
        {"context_servers": {"z": {"command": {"path": "uvx", "args": ["z@1.0.0"], "env": {}}}}},
    )
    ctx = load_context([cline, zed])
    assert ctx.servers[0].approval.status("write_file") == "auto"
    assert ctx.servers[1].command == "uvx" and ctx.servers[1].args == ["z@1.0.0"]


def test_generic_yaml_list(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    path = tmp_path / "agents.yaml"
    path.write_text(
        "servers:\n  - name: files\n    command: npx\n    args: ['-y', 'pkg']\n"
        "    roots: ['~']\n    requireApproval: '*'\n"
    )
    srv = load_context([str(path)]).servers[0]
    assert srv.roots == ["~"] and srv.approval.status("anything") == "required"


def test_manifest_shapes_and_naming(tmp_path: Path) -> None:
    t = {"name": "do_thing", "description": "d", "inputSchema": {"type": "object"}}
    plain = write_json(tmp_path, "alpha.tools.json", {"tools": [t]})
    rpc = write_json(tmp_path, "beta.json", {"jsonrpc": "2.0", "id": 1, "result": {"tools": [t]}})
    bare = write_json(tmp_path, "gamma-manifest.json", [t])
    named = write_json(tmp_path, "x.json", {"server": "delta", "tools": [t]})
    ctx = load_context([plain, rpc, bare, named])
    assert sorted(s.name for s in ctx.servers) == ["alpha", "beta", "delta", "gamma"]
    assert all(not s.from_config and len(s.tools) == 1 for s in ctx.servers)


def test_manifest_attaches_to_config_server(tmp_path: Path) -> None:
    cfg = write_json(tmp_path, ".mcp.json", {"mcpServers": {"gh": STDIO}})
    man = write_json(tmp_path, "m.json", {"tools": [{"name": "x", "description": ""}]})
    ctx = load_context([cfg], [f"gh={man}"])
    assert len(ctx.servers) == 1 and ctx.servers[0].tools[0].name == "x"
    assert ctx.servers[0].tools[0].location.line == 4  # line of "name": "x"


def test_parse_manifest_arg(tmp_path: Path) -> None:
    assert parse_manifest_arg("gh=tools.json") == ("gh", "tools.json")
    weird = tmp_path / "a=b.json"
    weird.write_text("{}")
    assert parse_manifest_arg(str(weird)) == (None, str(weird))
    assert server_name_for({}, "/x/github.tools.json") == "github"


@pytest.mark.parametrize(
    ("content", "message"),
    [("{not json", "invalid JSON"), ('{"hello": 1}', "not a recognised")],
)
def test_bad_inputs(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "x.json"
    path.write_text(content)
    with pytest.raises(InputError, match=message):
        load_context([str(path)])


def test_missing_file() -> None:
    with pytest.raises(InputError, match="file not found"):
        load_context(["/nonexistent/definitely/missing.json"])


def test_detect_client() -> None:
    assert detect_client("/p/.cursor/mcp.json") == "cursor"
    assert detect_client("/p/.vscode/mcp.json") == "vscode"
    assert detect_client("/p/team.json") == "generic"


def test_strip_jsonc_keeps_strings_and_lines() -> None:
    text = '{"url": "https://a.example//x", // c\n "b": 1,}'
    assert strip_jsonc(text) == '{"url": "https://a.example//x", \n "b": 1}'


def test_locate_line() -> None:
    text = (
        '{\n  "mcpServers": {\n    "a": {\n      "env": {\n        "TOKEN": "x"\n'
        "      }\n    }\n  }\n}"
    )
    assert locate_line(text, ("mcpServers", "a", "env", "TOKEN")) == 5
    assert locate_line(text, ("nope",)) is None


def test_discover_only_reads_project_files(tmp_path: Path) -> None:
    write_json(tmp_path, ".mcp.json", {"mcpServers": {}})
    write_json(tmp_path, ".cursor/mcp.json", {"mcpServers": {}})
    write_json(tmp_path, "unrelated.json", {"mcpServers": {}})
    found = [Path(p).relative_to(tmp_path).as_posix() for p in discover(tmp_path)]
    assert found == [".mcp.json", ".cursor/mcp.json"]
