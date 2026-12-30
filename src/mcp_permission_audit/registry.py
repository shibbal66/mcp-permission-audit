"""Rule registry.

A rule is a small function decorated with :func:`rule`. It receives the
:class:`AuditContext` and yields findings built with :meth:`RuleSpec.finding`,
so the rule only supplies what is specific to the case (evidence, location and,
when useful, a more precise severity or fix). Adding a rule means writing one
function in a module under ``mcp_permission_audit.rules``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .models import AuditContext, Finding, Location, Severity

RuleFunc = Callable[[AuditContext], Iterable[Finding]]

OWASP_LLM_2025 = {
    "LLM01": "LLM01:2025 Prompt Injection",
    "LLM02": "LLM02:2025 Sensitive Information Disclosure",
    "LLM03": "LLM03:2025 Supply Chain",
    "LLM06": "LLM06:2025 Excessive Agency",
}


@dataclass(frozen=True)
class RuleSpec:
    id: str
    name: str
    title: str
    severity: Severity
    why: str
    fix: str
    owasp: tuple[str, ...]
    cwe: tuple[str, ...]
    func: RuleFunc

    def finding(
        self,
        *,
        evidence: str,
        location: Location,
        server: str | None = None,
        tool: str | None = None,
        severity: Severity | None = None,
        title: str | None = None,
        why: str | None = None,
        fix: str | None = None,
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            title=title or self.title,
            severity=severity or self.severity,
            server=server,
            tool=tool,
            evidence=evidence,
            why=why or self.why,
            fix=fix or self.fix,
            owasp=self.owasp,
            cwe=self.cwe,
            location=location,
        )


_REGISTRY: dict[str, RuleSpec] = {}


def rule(
    *,
    id: str,
    name: str,
    title: str,
    severity: Severity,
    why: str,
    fix: str,
    owasp: tuple[str, ...] = (),
    cwe: tuple[str, ...] = (),
) -> Callable[[Callable[[RuleSpec, AuditContext], Iterable[Finding]]], RuleSpec]:
    """Register a rule. The decorated function gets ``(spec, ctx)``."""

    def decorator(func: Callable[[RuleSpec, AuditContext], Iterable[Finding]]) -> RuleSpec:
        if id in _REGISTRY:
            raise ValueError(f"duplicate rule id {id}")
        unknown = [o for o in owasp if o not in OWASP_LLM_2025]
        if unknown:
            raise ValueError(f"{id}: unknown OWASP ids {unknown}")

        spec_holder: list[RuleSpec] = []

        def bound(ctx: AuditContext) -> Iterable[Finding]:
            return func(spec_holder[0], ctx)

        spec = RuleSpec(id, name, title, severity, why, fix, owasp, cwe, bound)
        spec_holder.append(spec)
        _REGISTRY[id] = spec
        return spec

    return decorator


def all_rules() -> list[RuleSpec]:
    """Every registered rule, sorted by id. Importing ``rules`` registers them."""
    from . import rules  # noqa: F401  (import for side effect: registration)

    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def get_rule(rule_id: str) -> RuleSpec:
    for spec in all_rules():
        if spec.id == rule_id:
            return spec
    raise KeyError(rule_id)
