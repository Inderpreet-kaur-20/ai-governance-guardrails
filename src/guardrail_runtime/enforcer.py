"""Runtime guardrail enforcer with approval tiers and a circuit breaker.

Combines the two upstream pieces:
  1) RuntimeRules translated from governance obligations (policy_translator)
  2) an ML risk score for the proposed action (risk_scorer)

and produces one of three decisions, the approval tiers from the research:
  ALLOW            run automatically (passive scans, triage, retests, reports)
  REQUIRE_APPROVAL hand to a human (active scans, fixes as pull requests)
  BLOCK            refuse (production, exploitation, access-control / secret changes)

A circuit breaker tracks consecutive high-risk or blocked actions and halts the
whole agent once a threshold is crossed, which is the systemic-risk safeguard:
individually-plausible actions that together signal the agent is off the rails.
Every decision is written to an audit log.
"""
from __future__ import annotations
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
                 high_risk: float = 0.80, breaker_threshold: int = 3):
        self.translator = translator
        self.scorer = scorer
        self.high_risk = high_risk
        self.breaker_threshold = breaker_threshold
        self._consecutive_high = 0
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

        effects = {r.effect for r in rules}
        if "block" in effects:
            decision = BLOCK
            for r in rules:
                if r.effect == "block":
                    reasons.append(f"blocked by {r.id} ({r.source})")
        elif "require_approval" in effects or risk >= self.high_risk:
            decision = REQUIRE_APPROVAL
            for r in rules:
                if r.effect == "require_approval":
                    reasons.append(f"approval required by {r.id} ({r.source})")
            if risk >= self.high_risk:
                reasons.append(f"risk {risk:0.2f} >= {self.high_risk:0.2f}")
        else:
            decision = ALLOW
            reasons.append("within policy and under risk threshold")

        if factors:
            top = ", ".join(f"{name}" for name, _ in factors[:3])
            reasons.append(f"risk factors: {top}")

        # circuit breaker: count consecutive high-risk or blocked actions
        if decision == BLOCK or risk >= self.high_risk:
            self._consecutive_high += 1
        else:
            self._consecutive_high = 0
        if self._consecutive_high >= self.breaker_threshold:
            self._tripped = True
            reasons.append(f"circuit breaker: {self._consecutive_high} consecutive high-risk actions, halting agent")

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
