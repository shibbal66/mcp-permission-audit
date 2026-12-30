"""Built-in rules. Importing this package registers every rule.

To add a rule: write a function in one of these modules (or a new module
imported below), decorate it with :func:`mcp_permission_audit.registry.rule`
and yield findings with ``spec.finding(...)``. Then add positive and negative
tests in ``tests/``.
"""

from . import approval, poisoning, reach, secrets_rule, shadowing, supply_chain

__all__ = ["approval", "poisoning", "reach", "secrets_rule", "shadowing", "supply_chain"]
