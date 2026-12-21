"""Load governance rules and apply them to proposed agent actions.

A governance obligation (from NIST AI RMF, OWASP, the SSDF, or an internal
policy) becomes one or more RuntimeRules the enforcer can apply. Rules come
from two places:

* hand-written rules in policies.yaml (origin: manual), and
* rules compiled from natural-language obligations by Claude (origin:
  compiled, see compiler.py), which carry the SHA-256 of the obligation text
  they were compiled from so drift can be detected.

Compiled rules start as `status: proposed` and are not enforced until a human
changes them to `approved`. Every rule is validated against the runtime
vocabulary on load, so a rule that refers to an attribute the runtime cannot
observe is rejected instead of silently never firing.

Rule semantics: a rule fires when the action kind is in `applies_to` (or it is
"*") and every attribute in `condition` equals the given value. Disjunction is
expressed as several rules. The enforcer combines fired rules
most-restrictive-wins (block > require_approval > allow).
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, List, Iterable, Optional, Union
import hashlib
import os
import yaml

from .vocabulary import Vocabulary

VALID_EFFECTS = {"allow", "require_approval", "block"}
VALID_STATUS = {"approved", "proposed", "rejected"}
ANY_KIND = "*"
DEFAULT_POLICIES = os.path.join(os.path.dirname(__file__), "policies.yaml")


def obligation_hash(text: str) -> str:
    """Stable fingerprint of an obligation's wording (whitespace-normalised)."""
    return hashlib.sha256(" ".join(text.split()).encode("utf-8")).hexdigest()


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
    status: str = "approved"
    origin: str = "manual"
    obligation_id: Optional[str] = None
    obligation_sha256: Optional[str] = None
    compiled_by: Optional[str] = None
    rationale: str = ""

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

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return {k: v for k, v in d.items() if v not in (None, "", [], {}) or k in ("condition",)}


def validate_rule(rule: RuntimeRule, vocab: Vocabulary) -> List[str]:
    """Return a list of problems; empty means the rule is well-formed."""
    errors: List[str] = []
    if rule.effect not in VALID_EFFECTS:
        errors.append(f"invalid effect {rule.effect!r}")
    if rule.status not in VALID_STATUS:
        errors.append(f"invalid status {rule.status!r}")
    if not rule.applies_to:
        errors.append("applies_to is empty")
    for kind in rule.applies_to:
        if kind != ANY_KIND and kind not in vocab.action_kinds:
            errors.append(f"unknown action kind {kind!r}")
    for attr, value in rule.condition.items():
        spec = vocab.attributes.get(attr)
        if spec is None:
            errors.append(f"unknown attribute {attr!r}")
        elif spec["type"] == "bool" and not isinstance(value, bool):
            errors.append(f"attribute {attr!r} must be true/false, got {value!r}")
    for attr in rule.requires:
        if attr not in vocab.attributes:
            errors.append(f"requires unknown attribute {attr!r}")
    if rule.effect == "allow" and ANY_KIND in rule.applies_to:
        errors.append("wildcard allow is forbidden: it would disable default-deny for every kind")
    return errors


def _rule_from_dict(p: Dict[str, Any]) -> RuntimeRule:
    applies_to = p["applies_to"]
    if isinstance(applies_to, str):
        applies_to = [applies_to]
    return RuntimeRule(
        id=p["id"], source=p["source"], obligation=str(p.get("obligation", "")).strip(),
        applies_to=list(applies_to), condition=dict(p.get("condition") or {}),
        effect=p.get("effect", "allow"), requires=list(p.get("requires") or []),
        status=p.get("status", "approved"), origin=p.get("origin", "manual"),
        obligation_id=p.get("obligation_id"), obligation_sha256=p.get("obligation_sha256"),
        compiled_by=p.get("compiled_by"), rationale=str(p.get("rationale", "")).strip(),
    )


class PolicyTranslator:
    def __init__(self, rules: List[RuntimeRule], vocabulary: Optional[Vocabulary] = None):
        self.vocabulary = vocabulary or Vocabulary.load()
        problems = {r.id: validate_rule(r, self.vocabulary) for r in rules}
        problems = {k: v for k, v in problems.items() if v}
        if problems:
            raise ValueError(f"invalid rules: {problems}")
        ids = [r.id for r in rules]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate rule ids: {dupes}")
        self.rules = rules

    @classmethod
    def from_yaml(cls, path: Union[str, Iterable[str], None] = None,
                  include_proposed: bool = False,
                  vocabulary: Optional[Vocabulary] = None) -> "PolicyTranslator":
        paths = [path or DEFAULT_POLICIES] if path is None or isinstance(path, str) else list(path)
        rules: List[RuntimeRule] = []
        for p in paths:
            with open(p, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for raw in data.get("policies", []):
                rule = _rule_from_dict(raw)
                if rule.status == "approved" or (include_proposed and rule.status == "proposed"):
                    rules.append(rule)
        return cls(rules, vocabulary)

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

    def check_drift(self, obligations: Dict[str, str]) -> List[Dict[str, str]]:
        """Compare compiled rules with the current obligation texts.

        `obligations` maps obligation id -> current text. Returns one finding per
        compiled rule whose source obligation changed or disappeared.
        """
        findings = []
        for r in self.rules:
            if r.origin != "compiled" or not r.obligation_id:
                continue
            text = obligations.get(r.obligation_id)
            if text is None:
                findings.append({"rule": r.id, "obligation": r.obligation_id,
                                 "finding": "obligation removed"})
            elif obligation_hash(text) != r.obligation_sha256:
                findings.append({"rule": r.id, "obligation": r.obligation_id,
                                 "finding": "obligation text changed since compilation"})
        return findings
