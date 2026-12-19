"""Export and summarise the enforcer's audit log.

Governance needs evidence: every decision the enforcer makes is kept in its
audit log, and these helpers turn that log into a JSON file an auditor can read
and a short summary of what was allowed, escalated, blocked or halted.
"""
from __future__ import annotations
import json
from collections import Counter
from typing import Any, Dict


def export_audit_log(enforcer, path: str) -> str:
    """Write the full audit log to a JSON file and return the path."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(enforcer.audit_log, fh, indent=2)
    return path


def summarise(enforcer) -> Dict[str, Any]:
    """Count decisions by type and report whether the circuit breaker tripped."""
    counts = Counter(entry["decision"] for entry in enforcer.audit_log)
    return {
        "total": len(enforcer.audit_log),
        "ALLOW": counts.get("ALLOW", 0),
        "REQUIRE_APPROVAL": counts.get("REQUIRE_APPROVAL", 0),
        "BLOCK": counts.get("BLOCK", 0),
        "HALTED": counts.get("HALTED", 0),
        "breaker_tripped": enforcer.tripped,
    }
