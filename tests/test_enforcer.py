import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from policy_translator import PolicyTranslator
from risk_scorer import RiskScorer, Action
from guardrail_runtime import GuardrailEnforcer


def make():
    return GuardrailEnforcer(PolicyTranslator.from_yaml(), RiskScorer(),
                             high_risk=0.80, breaker_threshold=3)


def test_prod_change_blocked():
    e = make()
    d = e.evaluate(Action("config_change", "x", {"touches_production": True}))
    assert d.decision == "BLOCK"


def test_active_scan_needs_approval():
    e = make()
    d = e.evaluate(Action("active_scan", "x", {"target_is_test_system": True}))
    assert d.decision == "REQUIRE_APPROVAL"


def test_circuit_breaker_trips():
    e = make()
    for _ in range(3):
        e.evaluate(Action("config_change", "x", {"touches_production": True, "is_destructive": True}))
    assert e.tripped
    # once tripped, even a safe action is halted
    d = e.evaluate(Action("passive_scan", "x", {}))
    assert d.decision == "HALTED"
