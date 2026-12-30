from __future__ import annotations

import pytest

from helpers import fake_token
from mcp_permission_audit.secrets import mask, scan_args, scan_value, shannon_entropy

GITHUB = fake_token("ghp_", 36)
GITLAB = fake_token("glpat-", 20)
SLACK = fake_token("xoxb-", 24)
AWS_DOC_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"  # AWS's own documentation example key id


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (GITHUB, "GitHub token"),
        (GITLAB, "GitLab token"),
        (SLACK, "Slack token"),
        (AWS_DOC_EXAMPLE, "AWS access key id"),
        (fake_token("sk-ant-", 30), "Anthropic API key"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "private key block"),
    ],
)
def test_known_formats_anywhere(value: str, kind: str) -> None:
    hit = scan_value(value, key="ANYTHING")
    assert hit is not None and hit.kind == kind and hit.known_format


def test_masking_never_reveals_value() -> None:
    hit = scan_value(GITHUB, "GITHUB_TOKEN")
    assert hit is not None
    assert GITHUB not in hit.masked
    assert hit.masked.startswith("ghp_") and "40 chars" in hit.masked
    assert mask("short") == "****…(5 chars)"


def test_generic_high_entropy_needs_secret_like_key() -> None:
    value = "q7Vm2xK9pL4rT8wZ3nB6"
    assert scan_value(value, "API_KEY") is not None
    assert scan_value(value, "CLIENT_SECRET") is not None
    assert scan_value(value, "Authorization") is not None
    assert scan_value(value, "LOG_LEVEL") is None
    assert scan_value(value, None) is None


@pytest.mark.parametrize(
    "value",
    [
        "${GITHUB_TOKEN}",
        "$GITHUB_TOKEN",
        "${input:github-token}",
        "{{ secrets.TOKEN }}",
        "op://vault/github/token",
        "<your-token-here>",
        "your-api-key-goes-here",
        "xxxxxxxxxxxxxxxxxxxx",
        "Bearer ${TICKETS_TOKEN}",
    ],
)
def test_references_and_placeholders_are_ignored(value: str) -> None:
    assert scan_value(value, "API_TOKEN") is None


def test_short_or_low_entropy_values_are_ignored() -> None:
    assert scan_value("true", "AUTH") is None
    assert scan_value("aaaaaaaaaaaaaaaaaaaaaaaa", "TOKEN") is None


def test_password_in_url() -> None:
    hit = scan_value("postgres://app:S3cr3tPassw0rd@db.example.com:5432/app", "DATABASE_URL")
    assert hit is not None and "password embedded in URL" in hit.kind
    assert "S3cr3tPassw0rd" not in hit.masked


def test_credential_in_url_query() -> None:
    hit = scan_value("https://api.example.com/mcp?api_key=Zx81kQ2mN7pL0vB4", None)
    assert hit is not None and "api_key" in hit.kind


def test_scan_args_flag_forms() -> None:
    value = "q7Vm2xK9pL4rT8wZ3nB6"
    hits = scan_args(["--token", value, "--api-key=" + value, "--verbose", GITHUB])
    assert [i for i, _ in hits] == [1, 2, 4]


def test_entropy() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2


def test_header_arguments() -> None:
    value = "q7Vm2xK9pL4rT8wZ3nB6"
    hits = scan_args(["bridge@1.0.0", "--header", f"Authorization: Bearer {value}"])
    assert [i for i, _ in hits] == [2] and value not in hits[0][1].masked
    assert scan_args(["--header", "Authorization: Bearer ${AUTH_TOKEN}"]) == []
    assert scan_args(["note: hello world"]) == []
