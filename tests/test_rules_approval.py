"""MCPA001-MCPA004: side-effecting tools and human approval."""

from __future__ import annotations

from helpers import allow, ctx, run, server, tool
from mcp_permission_audit.models import Severity

REFUND = tool("refund_payment", "Refund a payment.")
LIST = tool("list_invoices", "List invoices.", annotations={"readOnlyHint": True})
DELETE = tool("delete_customer", "Delete a customer.")
WRITE = tool("create_invoice", "Create an invoice.")


# MCPA001 ---------------------------------------------------------------
def test_mcpa001_auto_approved_payment_is_critical() -> None:
    c = ctx(server("billing", REFUND, LIST), approvals=[allow("billing", "refund_payment")])
    [f] = run("MCPA001", c)
    assert (f.tool, f.severity, f.title) == (
        "refund_payment",
        Severity.CRITICAL,
        "Payment tool is auto-approved",
    )


def test_mcpa001_auto_approved_delete_is_high() -> None:
    c = ctx(server("crm", DELETE), approvals=[allow("crm", "delete_customer")])
    assert [f.severity for f in run("MCPA001", c)] == [Severity.HIGH]


def test_mcpa001_ignores_read_only_and_unlisted_tools() -> None:
    c = ctx(server("billing", REFUND, LIST), approvals=[allow("billing", "list_invoices")])
    assert run("MCPA001", c) == []


def test_mcpa001_deny_and_ask_win_over_allow() -> None:
    c = ctx(
        server("billing", REFUND),
        approvals=[
            allow("billing", "refund_payment"),
            allow("billing", "refund_payment", "required"),
        ],
    )
    assert run("MCPA001", c) == []


# MCPA002 ---------------------------------------------------------------
def test_mcpa002_groups_undeclared_tools_per_server() -> None:
    [f] = run("MCPA002", ctx(server("billing", REFUND, WRITE, LIST)))
    assert f.severity == Severity.HIGH  # payment, one step below critical
    assert "refund_payment (payment)" in f.evidence and "create_invoice (write)" in f.evidence
    assert "list_invoices" not in f.evidence
    assert f.tool is None


def test_mcpa002_single_tool_names_the_tool() -> None:
    [f] = run("MCPA002", ctx(server("billing", WRITE)))
    assert (f.tool, f.severity) == ("create_invoice", Severity.LOW)


def test_mcpa002_silent_when_approval_required_or_denied() -> None:
    required = ctx(server("billing", REFUND, WRITE), approvals=[allow("billing", "*", "required")])
    denied = ctx(
        server("billing", REFUND), approvals=[allow("billing", "refund_payment", "denied")]
    )
    assert run("MCPA002", required) == [] and run("MCPA002", denied) == []


def test_mcpa002_silent_for_read_only_servers() -> None:
    assert run("MCPA002", ctx(server("docs", LIST, tool("search_docs")))) == []


# MCPA003 ---------------------------------------------------------------
def test_mcpa003_wildcard_with_payment_tool_is_critical() -> None:
    c = ctx(server("billing", REFUND, LIST), approvals=[allow("billing")])
    [f] = run("MCPA003", c)
    assert f.severity == Severity.CRITICAL and "refund_payment (payment)" in f.evidence


def test_mcpa003_wildcard_without_manifest_is_high() -> None:
    [f] = run("MCPA003", ctx(server("x"), approvals=[allow("x")]))
    assert f.severity == Severity.HIGH and "unknown" in f.evidence


def test_mcpa003_wildcard_over_read_only_tools_is_low() -> None:
    [f] = run("MCPA003", ctx(server("docs", LIST), approvals=[allow("docs")]))
    assert f.severity == Severity.LOW


def test_mcpa003_no_wildcard_no_finding() -> None:
    assert (
        run(
            "MCPA003", ctx(server("billing", REFUND), approvals=[allow("billing", "list_invoices")])
        )
        == []
    )


def test_mcpa001_does_not_duplicate_wildcard() -> None:
    assert run("MCPA001", ctx(server("billing", REFUND), approvals=[allow("billing")])) == []


# MCPA004 ---------------------------------------------------------------
def test_mcpa004_read_only_hint_on_delete_tool() -> None:
    lying = tool("delete_customer", annotations={"readOnlyHint": True})
    [f] = run("MCPA004", ctx(server("crm", lying)))
    assert "readOnlyHint=true" in f.evidence and "delete" in f.evidence


def test_mcpa004_destructive_false_on_payment_tool() -> None:
    lying = tool("refund_payment", annotations={"destructiveHint": False})
    assert len(run("MCPA004", ctx(server("b", lying)))) == 1


def test_mcpa004_accurate_annotations_pass() -> None:
    honest = [
        tool("list_invoices", annotations={"readOnlyHint": True}),
        tool("delete_customer", annotations={"readOnlyHint": False, "destructiveHint": True}),
        tool("send_message", annotations={"destructiveHint": False}),
    ]
    assert run("MCPA004", ctx(server("x", *honest))) == []
