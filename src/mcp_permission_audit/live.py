"""Opt-in live mode: start a *local stdio* server and ask it for ``tools/list``.

This executes the server's command line exactly as the client would, so it is
only used when the user passes ``--live``. Remote (HTTP/SSE) servers are never
contacted.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import shutil
import subprocess
import threading
from collections import deque
from typing import Any

from . import __version__
from .models import Server

PROTOCOL_VERSION = "2025-06-18"
MAX_PAGES = 50


class LiveError(Exception):
    pass


class _StdioSession:
    def __init__(self, argv: list[str], env: dict[str, str], timeout: float) -> None:
        self.timeout = timeout
        self.stderr_tail: deque[str] = deque(maxlen=20)
        try:
            self.proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise LiveError(f"cannot start {argv[0]!r}: {exc}") from exc
        self.lines: queue.Queue[str | None] = queue.Queue()
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        self._stderr_thread = threading.Thread(target=self._pump_stderr, daemon=True)
        self._stderr_thread.start()
        self.next_id = 1

    def _pump_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _pump_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self.stderr_tail.append(line.rstrip())

    def send(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(message) + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise LiveError(f"server closed its input: {self._tail()}") from exc

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        msg_id = self.next_id
        self.next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        while True:
            try:
                line = self.lines.get(timeout=self.timeout)
            except queue.Empty as exc:
                raise LiveError(f"timed out after {self.timeout:g}s waiting for {method}") from exc
            if line is None:
                # let the stderr reader catch the last lines before reporting them
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.proc.wait(timeout=2)
                self._stderr_thread.join(timeout=1)
                raise LiveError(f"server exited before answering {method}: {self._tail()}")
            try:
                reply = json.loads(line)
            except json.JSONDecodeError:
                continue  # stray log output on stdout
            if not isinstance(reply, dict):
                continue
            if "method" in reply and "id" in reply:  # a request from the server
                self.send(
                    {
                        "jsonrpc": "2.0",
                        "id": reply["id"],
                        "error": {"code": -32601, "message": "not supported by auditor"},
                    }
                )
                continue
            if reply.get("id") != msg_id:
                continue
            if "error" in reply:
                raise LiveError(f"{method} failed: {reply['error']}")
            result = reply.get("result")
            return result if isinstance(result, dict) else {}

    def _tail(self) -> str:
        return " | ".join(self.stderr_tail) or "no stderr output"

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()


def _expand(value: str) -> str:
    return os.path.expandvars(value)


def fetch_tools(server: Server, timeout: float = 20.0) -> list[dict[str, Any]]:
    """Run the MCP handshake and return the raw tool objects from ``tools/list``."""
    if server.transport != "stdio" or not server.command:
        raise LiveError("only local stdio servers can be fetched live")
    executable = shutil.which(_expand(server.command)) or _expand(server.command)
    argv = [executable, *(_expand(a) for a in server.args)]
    env = {**os.environ, **{k: _expand(v) for k, v in server.env.items()}}

    session = _StdioSession(argv, env, timeout)
    try:
        session.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-permission-audit", "version": __version__},
            },
        )
        session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            result = session.request("tools/list", {"cursor": cursor} if cursor else {})
            page = result.get("tools")
            if isinstance(page, list):
                tools.extend(t for t in page if isinstance(t, dict))
            cursor = result.get("nextCursor") or None
            if not cursor:
                break
        return tools
    finally:
        session.close()
