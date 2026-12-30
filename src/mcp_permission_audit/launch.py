"""Understand how a stdio server is launched: which package/image, which version."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import PurePosixPath, PureWindowsPath

from .models import Server

NODE_RUNNERS = {"npx", "bunx", "pnpx"}
NODE_SUBCOMMAND_RUNNERS = {("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("bun", "x")}
PY_RUNNERS = {"uvx"}
CONTAINER_RUNNERS = {"docker", "podman"}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}

NODE_VALUE_FLAGS = {"-p", "--package", "--registry", "--cache", "--userconfig", "-c", "--call"}
UVX_VALUE_FLAGS = {
    "--from",
    "--with",
    "-w",
    "--python",
    "-p",
    "--index-url",
    "--extra-index-url",
    "--index",
    "--default-index",
    "--constraint",
    "-c",
    "--with-requirements",
}
DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "--env-file",
    "--mount",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "-l",
    "--label",
    "--platform",
    "--cpus",
    "-m",
    "--memory",
    "--add-host",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--pull",
    "-h",
    "--hostname",
    "--device",
    "--tmpfs",
    "--ulimit",
    "--restart",
}

EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
GIT_SHA = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class Launch:
    ecosystem: str  # npm | pypi | container | git | shell
    spec: str  # what was asked for, as written
    name: str  # package / image without version
    version: str | None  # version, tag or digest as written (None = none given)
    arg_index: int  # index of the package/image argument in server.args

    @property
    def pin_status(self) -> str:
        """``pinned``, ``range``, ``tag`` or ``none``."""
        v = self.version
        if not v:
            return "none"
        if self.ecosystem == "container":
            if v.startswith("sha256:"):
                return "pinned"
            return "tag" if v == "latest" else "pinned"
        if self.ecosystem == "git":
            return "pinned" if GIT_SHA.match(v) else "tag"
        if self.ecosystem == "pypi":
            if re.match(r"^(>=|<=|~=|>|<|!=)", v):
                return "range"
            return "tag" if v == "latest" else "pinned"
        if EXACT_VERSION.match(v.lstrip("=")):
            return "pinned"
        if re.match(r"^[\^~<>=*]|^\d+(\.\d+)?$|\.x$|\.\*$", v):
            return "range"
        return "tag"


def basename(command: str | None) -> str:
    if not command:
        return ""
    name = PureWindowsPath(command).name if "\\" in command else PurePosixPath(command).name
    return name.lower().removesuffix(".cmd").removesuffix(".exe") or name.lower()


def _positionals(args: list[str], value_flags: set[str], start: int = 0) -> list[int]:
    out: list[int] = []
    skip = False
    for i in range(start, len(args)):
        arg = args[i]
        if skip:
            skip = False
            continue
        if arg.startswith("-"):
            if "=" not in arg and arg in value_flags:
                skip = True
            continue
        out.append(i)
    return out


def _flag_values(args: list[str], flags: set[str]) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for i, arg in enumerate(args):
        if "=" in arg and arg.split("=", 1)[0] in flags:
            found.append((i, arg.split("=", 1)[1]))
        elif arg in flags and i + 1 < len(args):
            found.append((i + 1, args[i + 1]))
    return found


def _npm_spec(spec: str, index: int) -> Launch | None:
    if spec.startswith((".", "/", "~")) or spec.endswith((".js", ".mjs", ".cjs")):
        return None
    if spec.startswith(("github:", "git+", "git://", "https://")) or re.match(
        r"^[\w.-]+/[\w.-]+$", spec
    ):
        repo, _, ref = spec.partition("#")
        return Launch("git", spec, repo, ref or None, index)
    at = spec.rfind("@")
    if at > 0:
        return Launch("npm", spec, spec[:at], spec[at + 1 :] or None, index)
    return Launch("npm", spec, spec, None, index)


def _py_spec(spec: str, index: int) -> Launch | None:
    if spec.startswith((".", "/", "~")):
        return None
    if spec.startswith("git+"):
        url = spec.split("#", 1)[0]
        base, sep, ref = url.rpartition("@")
        if sep and "/" not in ref:
            return Launch("git", spec, base, ref, index)
        return Launch("git", spec, url, None, index)
    match = re.match(r"^([A-Za-z0-9_.\-\[\],]+?)\s*(==|@|>=|<=|~=|>|<|!=)\s*(.+)$", spec)
    if match:
        name, op, ver = match.groups()
        version = ver if op in ("==", "@") else op + ver
        return Launch("pypi", spec, name, version, index)
    return Launch("pypi", spec, spec, None, index)


def _container_spec(spec: str, index: int) -> Launch:
    if "@" in spec:
        name, _, digest = spec.partition("@")
        return Launch("container", spec, name, digest, index)
    last = spec.rsplit("/", 1)[-1]
    if ":" in last:
        name, _, tag = spec.rpartition(":")
        return Launch("container", spec, name, tag, index)
    return Launch("container", spec, spec, None, index)


def parse_launch(server: Server) -> list[Launch]:
    """Packages/images a server's command line downloads and runs."""
    cmd, args, offset = basename(server.command), server.args, 0
    if cmd in ("cmd", "cmd.exe") and len(args) >= 2 and args[0].lower() in ("/c", "/k"):
        # Windows configs often wrap the launcher: "cmd /c npx -y pkg"
        cmd, args, offset = basename(args[1]), args[2:], 2
    return [replace(x, arg_index=x.arg_index + offset) for x in _parse(cmd, args)]


def _parse(cmd: str, args: list[str]) -> list[Launch]:
    if cmd in NODE_RUNNERS or (cmd, args[0] if args else "") in NODE_SUBCOMMAND_RUNNERS:
        start = 0 if cmd in NODE_RUNNERS else 1
        explicit = _flag_values(args, {"-p", "--package"})
        if explicit:
            return [x for i, s in explicit if (x := _npm_spec(s, i))]
        pos = _positionals(args, NODE_VALUE_FLAGS, start)
        launch = _npm_spec(args[pos[0]], pos[0]) if pos else None
        return [launch] if launch else []
    if (
        cmd in PY_RUNNERS
        or (cmd == "uv" and args[:2] == ["tool", "run"])
        or (cmd == "pipx" and args[:1] == ["run"])
    ):
        start = 0 if cmd in PY_RUNNERS else (2 if cmd == "uv" else 1)
        explicit = _flag_values(args, {"--from", "--spec"})
        if explicit:
            return [x for i, s in explicit if (x := _py_spec(s, i))]
        pos = _positionals(args, UVX_VALUE_FLAGS | {"--spec"}, start)
        launch = _py_spec(args[pos[0]], pos[0]) if pos else None
        return [launch] if launch else []
    if cmd in CONTAINER_RUNNERS and args[:1] == ["run"]:
        pos = _positionals(args, DOCKER_VALUE_FLAGS, 1)
        return [_container_spec(args[pos[0]], pos[0])] if pos else []
    return []


def shell_script(server: Server) -> tuple[int, str] | None:
    """``(index, script)`` if the server is started as ``bash -c "<script>"`` or similar."""
    if basename(server.command) not in SHELLS:
        return None
    for i, arg in enumerate(server.args[:-1]):
        if arg.lower() in ("-c", "/c", "-command", "/k", "-lc"):
            return i + 1, server.args[i + 1]
    return None


def docker_mounts(server: Server) -> list[tuple[int, str]]:
    """Host paths bind-mounted into a container (``-v SRC:DST`` / ``--mount source=SRC``)."""
    if basename(server.command) not in CONTAINER_RUNNERS:
        return []
    mounts: list[tuple[int, str]] = []
    for i, value in _flag_values(server.args, {"-v", "--volume"}):
        drive = value[:2] if re.match(r"^[A-Za-z]:[\\/]", value) else ""
        mounts.append((i, drive + value[len(drive) :].split(":", 1)[0]))
    for i, value in _flag_values(server.args, {"--mount"}):
        for part in value.split(","):
            key, _, val = part.partition("=")
            if key in ("source", "src"):
                mounts.append((i, val))
    return mounts
