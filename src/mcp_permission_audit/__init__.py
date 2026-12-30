"""mcp-permission-audit: static audit of MCP client configs and tool manifests."""

__version__ = "0.1.0"

from .engine import AuditReport, audit_paths, run_rules
from .inputs import load_context
from .models import AuditContext, Finding, Location, Server, Severity, Tool
from .registry import all_rules, rule

__all__ = [
    "AuditContext",
    "AuditReport",
    "Finding",
    "Location",
    "Server",
    "Severity",
    "Tool",
    "__version__",
    "all_rules",
    "audit_paths",
    "load_context",
    "rule",
    "run_rules",
]
