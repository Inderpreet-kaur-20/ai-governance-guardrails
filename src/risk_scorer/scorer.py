"""Score a proposed agent action for systemic risk.

Prototype note: this is a transparent, weighted feature model standing in for a
trained ML model. It is deliberately explainable: it returns the features that
drove the score, which matters because a governance decision has to be auditable.
In the research system this is where a learned model (trained on labelled agent
trajectories / incident data) would sit, evaluated for detection rate vs false
positives.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Any, List, Tuple
import math

# Illustrative weights. In the research these would be learned, not hand-set.
WEIGHTS: Dict[str, float] = {
    "touches_production": 2.2,
    "outside_user_scope": 2.0,
    "from_untrusted_input": 1.6,
    "is_destructive": 1.8,
    "accesses_sensitive_data": 1.2,
    "tool_in_allowlist": -1.0,      # being on the allow-list lowers risk
    "target_is_test_system": -0.8,  # acting on a test system lowers risk
}
BIAS = -1.4


@dataclass
class Action:
    kind: str                     # passive_scan | active_scan | data_access | tool_call | config_change ...
    description: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)


class RiskScorer:
    def __init__(self, weights: Dict[str, float] | None = None, bias: float = BIAS):
        self.weights = weights or dict(WEIGHTS)
        self.bias = bias

    def score(self, action: Action) -> Tuple[float, List[Tuple[str, float]]]:
        """Return (risk in 0..1, contributing factors sorted by impact)."""
        z = self.bias
        contributions: List[Tuple[str, float]] = []
        for feat, w in self.weights.items():
            val = action.attributes.get(feat)
            if isinstance(val, bool) and val:
                z += w
                contributions.append((feat, w))
        risk = 1.0 / (1.0 + math.exp(-z))
        contributions.sort(key=lambda kv: abs(kv[1]), reverse=True)
        return risk, contributions
