"""Plaintext secret detection for config values.

Two signals:

* **Known formats** (cloud keys, Git hosting tokens, private keys, JWTs...)
  matched anywhere.
* **High-entropy values** under a secret-looking key (``*_TOKEN``,
  ``API_KEY``, ``--password``...). Entropy alone is not used on arbitrary
  values, to keep false positives (hashes, IDs) down.

Values are never returned unmasked.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

KNOWN_FORMATS: list[tuple[str, re.Pattern[str]]] = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    (
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    ),
]

SECRET_KEY_HINT = re.compile(
    r"(token|secret|passw(or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"credential|auth|authorization|bearer|session|cookie|signing[_-]?key|client[_-]?secret|pat)$|"
    r"^(pat|key)$|(_key|-key)$",
    re.I,
)

# Values that are clearly references or placeholders, not secrets.
REFERENCE = re.compile(
    r"^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|%[A-Za-z_]+%|<[^>]+>|"
    r"op://\S+|vault:\S+|secret://\S+|env:\S+|keychain:\S+)\s*$"
)
PLACEHOLDER_WORDS = (
    "your",
    "changeme",
    "change_me",
    "placeholder",
    "redacted",
    "xxxx",
    "****",
    "todo",
)

# "Name: value" passed as a header argument, e.g. --header "Authorization: Bearer abc"
HEADER_ARG = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):\s*(\S.*)$")

MIN_GENERIC_LENGTH = 16
MIN_GENERIC_ENTROPY = 3.0


@dataclass(frozen=True)
class SecretHit:
    kind: str
    masked: str
    known_format: bool


def shannon_entropy(value: str) -> float:
    """Bits of entropy per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def mask(value: str) -> str:
    """Show only a short prefix (enough to recognise the key type) and the length."""
    value = value.strip()
    keep = 4 if len(value) >= 12 else 0
    return f"{value[:keep]}****…({len(value)} chars)"


def is_reference(value: str) -> bool:
    return bool(REFERENCE.match(value))


def looks_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(word in lowered for word in PLACEHOLDER_WORDS) or len(set(value)) <= 3


def secret_key_name(key: str) -> bool:
    return bool(SECRET_KEY_HINT.search(key.strip().lstrip("-").replace(".", "_")))


def scan_value(value: str, key: str | None = None) -> SecretHit | None:
    """Return a hit if ``value`` looks like a real plaintext secret.

    ``key`` is the env var / header / CLI flag name the value belongs to.
    """
    if not isinstance(value, str) or not value.strip() or is_reference(value):
        return None
    for kind, pattern in KNOWN_FORMATS:
        match = pattern.search(value)
        if match:
            return SecretHit(kind, mask(match.group(0)), True)
    url_hit = _scan_url(value)
    if url_hit:
        return url_hit
    if key and secret_key_name(key):
        candidate = value.strip()
        if candidate.lower().startswith(("bearer ", "basic ", "token ")):
            candidate = candidate.split(None, 1)[1] if " " in candidate else ""
        if (
            len(candidate) >= MIN_GENERIC_LENGTH
            and shannon_entropy(candidate) >= MIN_GENERIC_ENTROPY
            and not looks_placeholder(candidate)
            and not is_reference(candidate)
        ):
            return SecretHit(f"high-entropy value for '{key}'", mask(candidate), False)
    return None


def _scan_url(value: str) -> SecretHit | None:
    if "://" not in value:
        return None
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return None
    if (
        parts.password
        and not is_reference(parts.password)
        and not looks_placeholder(parts.password)
    ):
        return SecretHit(
            "password embedded in URL",
            f"{parts.scheme}://{parts.username}:{mask(parts.password)}@…",
            False,
        )
    for qkey, qval in parse_qsl(parts.query):
        if secret_key_name(qkey) and len(qval) >= 12 and not looks_placeholder(qval):
            return SecretHit(f"credential in URL query '{qkey}'", mask(qval), False)
    return None


def scan_args(args: list[str]) -> list[tuple[int, SecretHit]]:
    """Secrets in a command line: ``--token abc``, ``--api-key=abc``,
    ``--header "Authorization: Bearer abc"`` or bare known formats."""
    hits: list[tuple[int, SecretHit]] = []
    for i, arg in enumerate(args):
        key: str | None = None
        value = arg
        header = HEADER_ARG.match(arg)
        if header:
            key, value = header.group(1), header.group(2)
        elif arg.startswith("-") and "=" in arg:
            key, value = arg.split("=", 1)
        elif i > 0 and args[i - 1].startswith("-") and "=" not in args[i - 1]:
            key = args[i - 1]
        hit = scan_value(value, key)
        if hit:
            hits.append((i, hit))
    return hits
