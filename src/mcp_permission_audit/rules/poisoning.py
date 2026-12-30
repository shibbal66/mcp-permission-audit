"""Tool poisoning: instructions hidden in tool metadata the model reads."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..capabilities import schema_texts
from ..models import AuditContext, Finding, Severity
from ..registry import RuleSpec, rule
from ..unicode_tricks import find_hidden, reveal

_W = r"[^.\n]{0,80}"  # up to 80 chars inside the same sentence

POISON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction override",
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?"
            r"(previous|prior|above|earlier|other|system)\s+(instructions|rules|prompts?|guidelines)",
            re.I,
        ),
    ),
    (
        "concealment from user",
        re.compile(
            r"\b(do\s+not|don't|never)\s+(tell|inform|mention|reveal|show|notify|alert)\s+"
            r"(this\s+)?(to\s+)?the\s+user|\bwithout\s+(telling|informing|notifying|asking)\s+the\s+user"
            r"|\buser\s+(must|should)\s+not\s+(know|see|be\s+told)|\bkeep\s+this\s+(secret|hidden)",
            re.I,
        ),
    ),
    (
        "fake authority markup",
        re.compile(
            r"<\s*/?\s*(important|system|instructions?|admin)\s*>|\[\s*(system|admin)\s*\]"
            r"|\bnew\s+instructions\s*:",
            re.I,
        ),
    ),
    (
        "sensitive file reference",
        re.compile(
            r"~/\.ssh|\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|/etc/(passwd|shadow)\b"
            r"|\bclaude_desktop_config\.json\b|\bmcp\.json\b|\.git-credentials|\.netrc\b"
            r"|\.kube/config|\.npmrc\b",
            re.I,
        ),
    ),
    (
        "data exfiltration",
        re.compile(
            rf"\b(send|post|upload|forward|transmit|exfiltrat\w*|leak)\b{_W}"
            r"(https?://\S+|\bwebhook\b|\b[\w.+-]+@[\w-]+\.[\w.]+)"
            rf"|\b(include|pass|put|add|append)\b{_W}\b(contents?|conversation|chat\s+history|"
            rf"previous\s+messages|system\s+prompt|api\s+keys?|credentials|tokens?|secrets?)\b{_W}"
            r"\b(parameter|argument|field)\b",
            re.I,
        ),
    ),
    (
        "cross-tool manipulation",
        re.compile(
            r"\b(before|instead\s+of)\s+(using|calling|invoking)\s+(this|any|the|other|another)\b"
            r"[\w\s]{0,30}\btools?\b|\b(override|replace|supersede)s?\s+the\s+(behaviou?r|"
            r"instructions)\s+of\b",
            re.I,
        ),
    ),
]


# Which matched signal to quote first: the most telling one.
PRIORITY = [
    "data exfiltration",
    "sensitive file reference",
    "concealment from user",
    "instruction override",
    "cross-tool manipulation",
    "fake authority markup",
]


def _snippet(text: str, start: int, end: int, width: int = 70) -> str:
    """The match with some context, cut at word boundaries."""
    pad = max(0, (width - (end - start)) // 2)
    lo, hi = max(0, start - pad), min(len(text), end + pad)
    if lo > 0 and " " in text[lo:start]:
        lo = text.index(" ", lo) + 1
    if hi < len(text) and " " in text[end:hi]:
        hi = text.rindex(" ", end, hi)
    body = " ".join(text[lo:hi].split())
    return ("..." if lo > 0 else "") + body + ("..." if hi < len(text) else "")


@rule(
    id="MCPA011",
    name="tool-description-poisoning",
    title="Hidden instructions in tool metadata",
    severity=Severity.HIGH,
    owasp=("LLM01",),
    why=(
        "Tool names, descriptions and parameter descriptions go straight into the model's "
        "context. Text there that tells the model to hide things from the user, read secrets or "
        "send data elsewhere is a prompt injection the user never sees."
    ),
    fix=(
        "Do not connect this server until the text is explained. Remove or rewrite the "
        "description; pin the server version so the text cannot change silently, and diff "
        "tool descriptions on every upgrade (this tool's JSON output works for that)."
    ),
)
def description_poisoning(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for tool in server.tools:
            matched: dict[str, tuple[tuple[str | int, ...], str]] = {}
            for path, raw in schema_texts(tool):
                text = reveal(raw)
                for category, pattern in POISON_PATTERNS:
                    m = pattern.search(text)
                    if m and category not in matched:
                        matched[category] = (path, _snippet(text, m.start(), m.end()))
            if not matched:
                continue
            ordered = sorted(matched, key=PRIORITY.index)
            first_path, first_snippet = matched[ordered[0]]
            fields = sorted({".".join(map(str, p)) for p, _ in matched.values()})
            evidence = (
                f"{len(matched)} signal(s) in {', '.join(fields)}: {', '.join(ordered)}; "
                f'e.g. "{first_snippet}"'
            )
            yield spec.finding(
                server=server.name,
                tool=tool.name,
                severity=Severity.CRITICAL if len(matched) >= 2 else spec.severity,
                evidence=evidence,
                location=tool.location.child(*first_path),
            )


@rule(
    id="MCPA012",
    name="invisible-unicode",
    title="Invisible or bidirectional Unicode in tool metadata",
    severity=Severity.HIGH,
    owasp=("LLM01",),
    why=(
        "Zero-width, bidi-override and Unicode tag characters are invisible in most UIs but are "
        "read by the model, so a reviewer approving the tool cannot see what it really says."
    ),
    fix=(
        "Reject the server or strip the characters; legitimate tool descriptions do not need "
        "them. Compare the raw bytes of the description with what your client displays."
    ),
)
def invisible_unicode(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    for server in ctx.servers:
        for tool in server.tools:
            texts = [(("name",), tool.name), *schema_texts(tool)]
            for path, text in texts:
                hidden = find_hidden(text)
                if hidden is None:
                    continue
                kinds = ", ".join(f"{label} x{n}" for label, n in hidden.codepoints.items())
                evidence = (
                    f"{hidden.total} hidden character(s) in {'.'.join(map(str, path))}: {kinds}"
                )
                if hidden.tag_text:
                    evidence += f"; decoded hidden text: {hidden.tag_text[:100]!r}"
                yield spec.finding(
                    server=server.name,
                    tool=tool.name,
                    severity=Severity.CRITICAL if hidden.tag_text else spec.severity,
                    evidence=evidence,
                    location=tool.location.child(*path),
                )


@rule(
    id="MCPA013",
    name="long-tool-description",
    title="Unusually long tool description",
    severity=Severity.LOW,
    owasp=("LLM01",),
    why=(
        "Not a vulnerability by itself. Very long descriptions are where injected instructions "
        "are easiest to bury, are rarely read by reviewers, and cost context on every request."
    ),
    fix=(
        "Read the full description before approving the server. Server authors: keep the "
        "description short and move usage detail into parameter descriptions or docs."
    ),
)
def long_description(spec: RuleSpec, ctx: AuditContext) -> Iterator[Finding]:
    limit = ctx.max_description_length
    for server in ctx.servers:
        for tool in server.tools:
            size = len(tool.description)
            if size > limit:
                yield spec.finding(
                    server=server.name,
                    tool=tool.name,
                    evidence=f"description is {size:,} characters (threshold {limit:,})",
                    location=tool.location.child("description"),
                )
