"""Measure how much of an agent's action space the governance rules cover.

Coverage is one of the core research questions: an obligation that never maps
to an enforced rule is a gap between policy and practice. This reports, for a
given set of action kinds, which are governed by at least one rule and which
are not, so uncovered action types are visible instead of silently allowed.
"""
from __future__ import annotations
from typing import Dict, Iterable, List, Any


def coverage_report(translator, action_kinds: Iterable[str]) -> Dict[str, Any]:
    kinds: List[str] = sorted(set(action_kinds))
    rules_by_kind = {k: sorted(r.id for r in translator.rules if r.applies_to == k) for k in kinds}
    covered = [k for k in kinds if rules_by_kind[k]]
    uncovered = [k for k in kinds if not rules_by_kind[k]]
    ratio = len(covered) / len(kinds) if kinds else 1.0
    return {"rules_by_kind": rules_by_kind, "covered": covered,
            "uncovered": uncovered, "coverage": round(ratio, 3)}
