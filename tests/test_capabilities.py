from __future__ import annotations

import pytest

from helpers import tool
from mcp_permission_audit.capabilities import (
    classify,
    command_parameter,
    schema_texts,
    tokenize,
    url_parameter,
)


@pytest.mark.parametrize(
    ("name", "tokens"),
    [
        ("createOrUpdateFile", ["create", "or", "update", "file"]),
        ("delete-repo", ["delete", "repo"]),
        ("fs.write_file", ["fs", "write", "file"]),
        ("HTTPRequest", ["httprequest"]),
    ],
)
def test_tokenize(name: str, tokens: list[str]) -> None:
    assert tokenize(name) == tokens


@pytest.mark.parametrize(
    ("name", "category"),
    [
        ("refund_payment", "payment"),
        ("transferFunds", "payment"),
        ("execute_command", "exec"),
        ("delete_customer", "delete"),
        ("merge_pull_request", "deploy"),
        ("send_message", "send"),
        ("create_invoice", "write"),
        ("close_ticket", "write"),
    ],
)
def test_classify_by_name(name: str, category: str) -> None:
    cap = classify(tool(name))
    assert cap is not None and cap.category == category


@pytest.mark.parametrize("name", ["list_invoices", "get_post", "read_email", "search_files"])
def test_read_only_names_are_not_classified(name: str) -> None:
    assert classify(tool(name)) is None


def test_most_severe_category_wins() -> None:
    cap = classify(tool("update_and_delete_record"))
    assert cap is not None and cap.category == "delete"


def test_command_parameter_makes_tool_exec() -> None:
    t = tool("helper", props={"command": {"type": "string"}})
    cap = classify(t)
    assert cap is not None and cap.category == "exec"
    assert command_parameter(t) == "command"


def test_restricted_command_parameter_is_not_free_form() -> None:
    t = tool("helper", props={"command": {"type": "string", "enum": ["status", "version"]}})
    assert command_parameter(t) is None


def test_description_signal() -> None:
    cap = classify(tool("manage_account", "Permanently deletes the account and all data."))
    assert cap is not None and cap.category == "delete"


def test_destructive_hint_alone() -> None:
    cap = classify(tool("account_tool", annotations={"destructiveHint": True}))
    assert cap is not None and cap.category == "annotated-destructive"


def test_url_parameter_detection() -> None:
    assert url_parameter(tool("fetch", props={"url": {"type": "string"}})) == "url"
    assert url_parameter(tool("hook", props={"callback_url": {"type": "string"}})) == "callback_url"
    assert url_parameter(tool("x", props={"link": {"type": "string", "format": "uri"}})) == "link"
    restricted = {"url": {"type": "string", "pattern": "^https://docs\\.example\\.com/"}}
    assert url_parameter(tool("fetch", props=restricted)) is None


def test_schema_texts_include_parameter_descriptions() -> None:
    t = tool("x", "top", props={"a": {"type": "string", "description": "inner"}})
    texts = dict(schema_texts(t))
    assert texts[("description",)] == "top"
    assert texts[("inputSchema", "properties", "a", "description")] == "inner"
