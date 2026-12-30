"""Command line interface: ``mcp-audit``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config_loader import apply_approvals
from .engine import run_rules
from .inputs import build_context, discover
from .live import LiveError, fetch_tools
from .manifest_loader import load_tools
from .models import AuditContext, Severity
from .registry import OWASP_LLM_2025, all_rules
from .reporters import FORMATS, render
from .sources import InputError

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
SEVERITY_CHOICES = [s.label for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-audit",
        description=(
            "Audit MCP client configs and tool manifests for excessive agency, tool poisoning, "
            "plaintext secrets and supply-chain risk. With no PATH, project files in the "
            "current directory (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, "
            ".claude/settings.json, .claude/settings.local.json, mcp.json) are used."
        ),
        epilog=(
            "exit codes: 0 = no finding at or above --fail-on, 1 = findings at or above "
            "--fail-on, 2 = usage or input error"
        ),
    )
    p.add_argument("paths", nargs="*", metavar="PATH", help="config or manifest files")
    p.add_argument(
        "-m",
        "--manifest",
        action="append",
        default=[],
        metavar="[NAME=]FILE",
        help="tools/list output for server NAME (default: name from the file name)",
    )
    p.add_argument("-f", "--format", choices=FORMATS, default="table")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    p.add_argument(
        "--fail-on",
        choices=[*SEVERITY_CHOICES, "never"],
        default="high",
        help="exit 1 if any finding is at or above this severity (default: high)",
    )
    p.add_argument(
        "--min-severity",
        choices=SEVERITY_CHOICES,
        default="low",
        help="hide findings below this severity (default: low)",
    )
    p.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE",
        help="skip a rule id (repeatable or comma-separated)",
    )
    p.add_argument("--max-description-length", type=int, default=1500, metavar="N")
    p.add_argument(
        "--live",
        action="store_true",
        help="START each local stdio server from the configs and fetch tools/list "
        "(runs their code; remote servers are never contacted)",
    )
    p.add_argument("--live-timeout", type=float, default=20.0, metavar="SECONDS")
    p.add_argument("--save-manifests", metavar="DIR", help="with --live, save fetched manifests")
    p.add_argument("--compact", action="store_true", help="table format: one line per finding")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--list-rules", action="store_true", help="print the rules and exit")
    p.add_argument("--version", action="version", version=f"mcp-audit {__version__}")
    return p


def list_rules() -> str:
    lines = [f"{'RULE':<8} {'SEVERITY':<9} {'OWASP':<12} TITLE"]
    for spec in all_rules():
        lines.append(
            f"{spec.id:<8} {spec.severity.label:<9} {','.join(spec.owasp):<12} {spec.title}"
        )
    lines.append("")
    lines += [f"{key}: {name}" for key, name in OWASP_LLM_2025.items()]
    return "\n".join(lines) + "\n"


def run_live(ctx: AuditContext, timeout: float, save_dir: str | None) -> None:
    for server in ctx.servers:
        if server.transport != "stdio" or not server.command or server.tools:
            continue
        print(f"live: starting {server.name}: {' '.join(server.argv)}", file=sys.stderr)
        try:
            raw = fetch_tools(server, timeout=timeout)
        except LiveError as exc:
            print(f"live: {server.name}: {exc}", file=sys.stderr)
            continue
        tools = load_tools({"tools": raw}, server.location.file or "<live>")
        for i, tool in enumerate(tools):
            tool.location = server.location.child("tools/list", i)
        server.tools.extend(tools)
        print(f"live: {server.name}: {len(tools)} tool(s)", file=sys.stderr)
        if save_dir:
            out = Path(save_dir)
            out.mkdir(parents=True, exist_ok=True)
            target = out / f"{server.name}.tools.json"
            payload = {"server": server.name, "tools": raw}
            target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", "utf-8")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_rules:
        sys.stdout.write(list_rules())
        return EXIT_OK

    paths = list(args.paths)
    if not paths:
        paths = discover(".")
        if not paths:
            print(
                "mcp-audit: no PATH given and no project MCP config found in the current "
                "directory (try: mcp-audit path/to/mcp.json)",
                file=sys.stderr,
            )
            return EXIT_ERROR

    disabled = [d.strip() for item in args.disable for d in item.split(",") if d.strip()]
    known = {r.id for r in all_rules()}
    unknown = [d for d in disabled if d.upper() not in known]
    if unknown:
        print(f"mcp-audit: unknown rule id(s): {', '.join(unknown)}", file=sys.stderr)
        return EXIT_ERROR

    try:
        ctx, approvals = build_context(
            paths, args.manifest, max_description_length=args.max_description_length
        )
    except InputError as exc:
        print(f"mcp-audit: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.live:
        run_live(ctx, args.live_timeout, args.save_manifests)
    apply_approvals(ctx.servers, approvals)

    report = run_rules(ctx, disabled=disabled, min_severity=Severity.parse(args.min_severity))
    to_terminal = args.output is None
    colour = (
        to_terminal
        and args.format == "table"
        and not args.no_color
        and "NO_COLOR" not in os.environ
        and sys.stdout.isatty()
    )
    text = render(report, args.format, colour=colour, compact=args.compact)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)

    threshold = None if args.fail_on == "never" else Severity.parse(args.fail_on)
    return EXIT_FINDINGS if report.fails(threshold) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
