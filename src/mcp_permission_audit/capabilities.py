"""Heuristics that classify what a tool can do from its name, description,
input schema and MCP annotations.

These are deliberately simple and explainable: every classification carries
the reason it was made, which ends up in the finding's evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .models import Severity, Tool

# Verb tokens (from the tool *name*) that indicate a side effect, by category.
CATEGORY_VERBS: dict[str, frozenset[str]] = {
    "payment": frozenset(
        {"pay", "charge", "refund", "payout", "transfer", "withdraw", "purchase", "buy", "wire"}
    ),
    "exec": frozenset(
        {"exec", "execute", "run", "shell", "bash", "sh", "powershell", "eval", "spawn", "terminal"}
    ),
    "delete": frozenset(
        {
            "delete",
            "remove",
            "rm",
            "destroy",
            "drop",
            "truncate",
            "purge",
            "wipe",
            "erase",
            "revoke",
        }
    ),
    "deploy": frozenset(
        {"deploy", "release", "merge", "push", "rollback", "publish", "terminate", "shutdown"}
    ),
    "send": frozenset(
        {"send", "sms", "notify", "post", "reply", "forward", "tweet", "invite", "broadcast"}
    ),
    "write": frozenset(
        {
            "write",
            "create",
            "update",
            "edit",
            "modify",
            "set",
            "put",
            "patch",
            "upload",
            "move",
            "rename",
            "insert",
            "upsert",
            "add",
            "replace",
            "commit",
            "approve",
            "close",
            "cancel",
            "archive",
            "assign",
        }
    ),
}

# Ordered from most to least severe; a tool gets its most severe category.
CATEGORY_SEVERITY: dict[str, Severity] = {
    "payment": Severity.CRITICAL,
    "exec": Severity.CRITICAL,
    "delete": Severity.HIGH,
    "deploy": Severity.HIGH,
    "send": Severity.HIGH,
    "write": Severity.MEDIUM,
    "annotated-destructive": Severity.HIGH,
}

# Description phrases that indicate an irreversible side effect even when the
# name is vague (e.g. a tool called ``manage_account``).
DESCRIPTION_SIGNALS: list[tuple[str, re.Pattern[str]]] = [
    ("payment", re.compile(r"\b(transfer|send|move)s?\s+(funds|money|payments?)\b", re.I)),
    ("payment", re.compile(r"\b(issue|create)s?\s+(a\s+)?refunds?\b", re.I)),
    (
        "exec",
        re.compile(
            r"\b(execute|run)s?\s+(an?\s+)?(arbitrary\s+)?(shell|bash|system|terminal)\b", re.I
        ),
    ),
    ("delete", re.compile(r"\bpermanently\s+(delete|remove|erase)s?\b", re.I)),
    ("delete", re.compile(r"\b(cannot|can't|can not)\s+be\s+undone\b", re.I)),
]

COMMAND_PARAM_NAMES = frozenset(
    {"command", "cmd", "script", "shell", "shell_command", "commandline"}
)
URL_PARAM_NAMES = frozenset(
    {"url", "uri", "endpoint", "webhook", "webhook_url", "target_url", "href"}
)
READ_ONLY_VERBS = frozenset(
    {"get", "list", "read", "search", "find", "fetch", "query", "describe", "show"}
)

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def tokenize(name: str) -> list[str]:
    """Split ``createOrUpdateFile`` / ``delete-repo`` / ``fs.write`` into lowercase tokens."""
    spaced = _CAMEL.sub(" ", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


@dataclass(frozen=True)
class Capability:
    category: str
    reason: str

    @property
    def severity(self) -> Severity:
        return CATEGORY_SEVERITY[self.category]


def _rank(category: str) -> int:
    return list(CATEGORY_SEVERITY).index(category)


def name_capability(tool: Tool) -> Capability | None:
    """Most severe side-effect category implied by the tool *name*.

    Names that start with a read verb (``get_post``, ``read_email``) are treated
    as reads: the later token is a noun, not an action.
    """
    tokens = tokenize(tool.name)
    if not tokens or tokens[0] in READ_ONLY_VERBS:
        return None
    hits = [(cat, tok) for tok in tokens for cat, verbs in CATEGORY_VERBS.items() if tok in verbs]
    if not hits:
        return None
    cat, tok = min(hits, key=lambda h: _rank(h[0]))
    return Capability(cat, f"name contains '{tok}'")


def classify(tool: Tool) -> Capability | None:
    """Side-effect capability of a tool, or ``None`` if it looks read-only.

    Sources, strongest first: input schema accepting a shell command, tool name
    verbs, description phrases, then the ``destructiveHint`` annotation. A
    ``readOnlyHint: true`` annotation is *not* trusted to cancel a name match;
    rule MCPA013 reports that contradiction instead.
    """
    candidates: list[Capability] = []
    param = command_parameter(tool)
    if param:
        candidates.append(Capability("exec", f"input '{param}' takes a command string"))
    by_name = name_capability(tool)
    if by_name:
        candidates.append(by_name)
    for cat, pattern in DESCRIPTION_SIGNALS:
        match = pattern.search(tool.description or "")
        if match:
            candidates.append(Capability(cat, f"description says '{match.group(0)}'"))
            break
    if (
        not candidates
        and tool.annotations.get("destructiveHint") is True
        and (tool.annotations.get("readOnlyHint") is not True)
    ):
        candidates.append(Capability("annotated-destructive", "annotation destructiveHint=true"))
    if not candidates:
        return None
    return min(candidates, key=lambda c: _rank(c.category))


def _properties(schema: Any) -> dict[str, Any]:
    if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
        return schema["properties"]
    return {}


def command_parameter(tool: Tool) -> str | None:
    """Name of a free-form string input that looks like a shell command."""
    for pname, pschema in _properties(tool.input_schema).items():
        if pname.lower() in COMMAND_PARAM_NAMES and _is_free_string(pschema):
            return pname
    return None


def url_parameter(tool: Tool) -> str | None:
    """Name of a free-form string input that takes an arbitrary URL."""
    for pname, pschema in _properties(tool.input_schema).items():
        lowered = pname.lower()
        is_url_name = lowered in URL_PARAM_NAMES or lowered.endswith("_url")
        is_url_format = isinstance(pschema, dict) and pschema.get("format") in {"uri", "url"}
        if (is_url_name or is_url_format) and _is_free_string(pschema):
            return pname
    return None


def _is_free_string(pschema: Any) -> bool:
    """True for a string input with no enum/const/pattern restriction."""
    if not isinstance(pschema, dict):
        return False
    ptype = pschema.get("type")
    if ptype not in ("string", None) and not (isinstance(ptype, list) and "string" in ptype):
        return False
    return not any(k in pschema for k in ("enum", "const", "pattern"))


def schema_texts(tool: Tool) -> list[tuple[tuple[str | int, ...], str]]:
    """All human-readable strings a model sees for a tool, with their paths."""
    texts: list[tuple[tuple[str | int, ...], str]] = []
    if tool.title:
        texts.append((("title",), tool.title))
    if tool.description:
        texts.append((("description",), tool.description))

    def walk(node: Any, path: tuple[str | int, ...]) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("description", "title") and isinstance(value, str):
                    texts.append(((*path, key), value))
                else:
                    walk(value, (*path, key))
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, (*path, i))

    walk(tool.input_schema, ("inputSchema",))
    return texts
