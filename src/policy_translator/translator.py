"""Translate governance obligations into enforceable runtime rules.

This is the heart of the "policy -> guardrail" bridge. A governance obligation
(from NIST AI RMF, OWASP, the SSDF, or an internal policy) is written once in
policies.yaml and compiled here into a RuntimeRule the enforcer can apply to a
proposed action. Because every rule keeps a link back to its source obligation,
the policy and the running control cannot drift apart.

Prototype note: here the YAML already carries a structured condition. In the
research system this compile step is where NLP / ML would map a natural-language
obligation to a structured, checkable rule, and where coverage would be measured.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Any, List
import os
import yaml

VALID_EFFECTS = {"allow", "require_approval", "block"}


@dataclass
class RuntimeRule:
    id: str
    source: str
    obligation: str
    applies_to: str
    condition: Dict[str, Any] = field(default_factory=dict)
    effect: str = "allow"

    def matches(self, action: "Action") -> bool:  # noqa: F821
        """A rule fires when the action type matches and every condition holds."""
        if self.applies_to != action.kind:
            return False
        for key, expected in self.condition.items():
            if action.attributes.get(key) != expected:
                return False
        return True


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
            rules.append(RuntimeRule(
                id=p["id"], source=p["source"], obligation=p.get("obligation", "").strip(),
                applies_to=p["applies_to"], condition=p.get("condition") or {}, effect=effect,
            ))
        return cls(rules)

    def rules_for(self, action: "Action") -> List[RuntimeRule]:  # noqa: F821
        return [r for r in self.rules if r.matches(action)]
