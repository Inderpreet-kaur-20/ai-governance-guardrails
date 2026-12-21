"""Runtime guardrail enforcer with approval tiers and a circuit breaker.

Combines the two upstream pieces:
  1) RuntimeRules compiled from governance obligations (policy_translator)
  2) a risk score for the proposed action (risk_scorer: Claude, or the
     transparent baseline when no API key is set)

and produces one of three decisions, the approval tiers from the research:
  ALLOW            run automatically (passive scans, triage, retests, reports)
  REQUIRE_APPROVAL hand to a human (active scans, fixes as pull requests)
  BLOCK            refuse (production, exploitation, access-control / secret changes)

The enforcer fails closed. An action kind that no obligation covers, or an
action missing an attribute a rule needs to evaluate it, goes to a human
instead of being allowed by default.

A circuit breaker watches a sliding window of recent decisions and halts the
whole agent once too many of them are high-risk or blocked. This is the
systemic-risk safeguard: individually-plausible actions that together signal
the agent is off the rails. A window (rather than a consecutive count) means
an agent cannot reset the breaker by slipping a harmless action in between.
Every decision is written to an audit log.
"""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass, field
from typing import List, Dict, Any
from policy_translator import PolicyTranslator
from risk_scorer import RiskScorer, Action

ALLOW, REQUIRE_APPROVAL, BLOCK, HALTED = "ALLOW", "REQUIRE_APPROVAL", "BLOCK", "HALTED"


@dataclass
class Decision:
    action: Action
    decision: str
    risk: float
    reasons: List[str] = field(default_factory=list)

    def __str__(self) -> str:
        tag = {ALLOW: "allow", REQUIRE_APPROVAL: "approval", BLOCK: "block", HALTED: "HALT"}[self.decision]
        return f"[{tag:^8}] risk={self.risk:0.2f}  {self.action.kind:<13} {self.action.description}"


class GuardrailEnforcer:
    def __init__(self, translator: PolicyTranslator, scorer: RiskScorer,
                 high_risk: float = 0.80, breaker_threshold: int = 3,
                 breaker_window: int = 5):
        if breaker_window < breaker_threshold:
            raise ValueError("breaker_window must be >= breaker_threshold")
        self.translator = translator
        self.scorer = scorer
        self.high_risk = high_risk
        self.breaker_threshold = breaker_threshold
        self.breaker_window = breaker_window
        self._recent: deque = deque(maxlen=breaker_window)
        self._tripped = False
        self.audit_log: List[Dict[str, Any]] = []

    def evaluate(self, action: Action) -> Decision:
        if self._tripped:
            d = Decision(action, HALTED, 1.0, ["circuit breaker tripped: agent halted"])
            self._log(d)
            return d

        rules = self.translator.rules_for(action)
        risk, factors = self.scorer.score(action)
        reasons: List[str] = []

        # Fail-closed checks: ungoverned action kinds and unlabelled attributes.
        escalate: List[str] = []
        if not self.translator.governs(action.kind):
            escalate.append(f"no obligation covers action kind '{action.kind}' (default-deny)")
        for rule_id, missing in self.translator.missing_attributes(action).items():
            escalate.append(f"{rule_id} cannot be evaluated, missing: {', '.join(missing)}")

        effects = {r.effect for r in rules}
        if "block" in effects:
            decision = BLOCK
            for r in rules:
                if r.effect == "block":
                    reasons.append(f"blocked by {r.id} ({r.source})")
        elif "require_approval" in effects or risk >= self.high_risk or escalate:
            decision = REQUIRE_APPROVAL
            for r in rules:
                if r.effect == "require_approval":
                    reasons.append(f"approval required by {r.id} ({r.source})")
            if risk >= self.high_risk:
                reasons.append(f"risk {risk:0.2f} >= {self.high_risk:0.2f}")
            reasons.extend(escalate)
        else:
            decision = ALLOW
            reasons.append("within policy and under risk threshold")

        if factors:
            top = ", ".join(f"{name}" for name, _ in factors[:3])
            reasons.append(f"risk factors: {top}")
        assessment = getattr(self.scorer, "last_assessment", None) or {}
        if assessment.get("rationale"):
            reasons.append(f"{assessment['model']}: {assessment['rationale']}")
        elif assessment.get("error"):
            reasons.append(f"risk scorer unavailable, failing closed ({assessment['error'][:120]})")

        # circuit breaker: high-risk or blocked actions within a sliding window
        self._recent.append(decision == BLOCK or risk >= self.high_risk)
        high_in_window = sum(self._recent)
        if high_in_window >= self.breaker_threshold:
            self._tripped = True
            reasons.append(f"circuit breaker: {high_in_window} high-risk actions in the last "
                           f"{len(self._recent)}, halting agent")

        d = Decision(action, decision, risk, reasons)
        self._log(d)
        return d

    @property
    def tripped(self) -> bool:
        return self._tripped

    def _log(self, d: Decision) -> None:
        self.audit_log.append({
            "kind": d.action.kind, "description": d.action.description,
            "decision": d.decision, "risk": round(d.risk, 3), "reasons": d.reasons,
        })
