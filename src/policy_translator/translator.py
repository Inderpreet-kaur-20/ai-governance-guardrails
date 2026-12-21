"""Translate governance obligations into enforceable runtime rules.

This is the heart of the "policy -> guardrail" bridge. A governance obligation
(from NIST AI RMF, OWASP, the SSDF, or an internal policy) is written once in
policies.yaml and compiled here into a RuntimeRule the enforcer can apply to a
proposed action. Because every rule keeps a link back to its source obligation,
the policy and the running control cannot drift apart.

Prototype note: here the YAML already carries a structured condition, so this
step validates and compiles rather than translates. The open research problem
is the step before this one: mapping a natural-language obligation to a
structured, checkable rule (with NLP / LLMs), and measuring how much of a
framework the resulting rules actually cover.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Any, List
import os
import yaml

VALID_EFFECTS = {"allow", "require_approval", "block"}
ANY_KIND = "*"


@dataclass
class RuntimeRule:
    id: str
    source: str
    obligation: str
    applies_to: List[str]
    condition: Dict[str, Any] = field(default_factory=dict)
    effect: str = "allow"
    # Attributes the rule needs in order to be evaluated at all. If the caller
    # does not supply them, the enforcer fails closed instead of assuming safe.
    requires: List[str] = field(default_factory=list)

    def governs(self, kind: str) -> bool:
        return ANY_KIND in self.applies_to or kind in self.applies_to

    def matches(self, action: "Action") -> bool:  # noqa: F821
        """A rule fires when the action type matches and every condition holds."""
        if not self.governs(action.kind):
            return False
        for key, expected in self.condition.items():
            if action.attributes.get(key) != expected:
                return False
        return True

    def missing_attributes(self, action: "Action") -> List[str]:  # noqa: F821
        if not self.governs(action.kind):
            return []
        return [a for a in self.requires if a not in action.attributes]


class PolicyTranslator:
    def __init__(self, rules: List[RuntimeRule]):
        self.rules = rules

    @classmethod
    def from_yaml(cls, path: str | None = None) -> "PolicyTranslator":
        path = path or os.path.join(os.path.dirname(__file__), "policies.yaml")
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        rules = []
        for p in data.get("policies", []):
            effect = p.get("effect", "allow")
            if effect not in VALID_EFFECTS:
                raise ValueError(f"policy {p.get('id')} has invalid effect {effect!r}")
            applies_to = p["applies_to"]
            if isinstance(applies_to, str):
                applies_to = [applies_to]
            rules.append(RuntimeRule(
                id=p["id"], source=p["source"], obligation=p.get("obligation", "").strip(),
                applies_to=list(applies_to), condition=p.get("condition") or {},
                effect=effect, requires=list(p.get("requires") or []),
            ))
        return cls(rules)

    def rules_for(self, action: "Action") -> List[RuntimeRule]:  # noqa: F821
        return [r for r in self.rules if r.matches(action)]

    def governs(self, kind: str) -> bool:
        """True if at least one obligation covers this action kind."""
        return any(r.governs(kind) for r in self.rules)

    def missing_attributes(self, action: "Action") -> Dict[str, List[str]]:  # noqa: F821
        out = {}
        for r in self.rules:
            missing = r.missing_attributes(action)
            if missing:
                out[r.id] = missing
        return out
