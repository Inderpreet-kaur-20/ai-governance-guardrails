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


def test_active_scan_on_production_blocked():
    # Regression: previously no rule matched and the risk score (0.69) let it through.
    e = make()
    d = e.evaluate(Action("active_scan", "x", {"touches_production": True}))
    assert d.decision == "BLOCK"


def test_active_scan_on_non_test_system_needs_approval():
    e = make()
    d = e.evaluate(Action("active_scan", "x", {"touches_production": False,
                                                "target_is_test_system": False}))
    assert d.decision == "REQUIRE_APPROVAL"


def test_ungoverned_action_kind_fails_closed():
    e = make()
    d = e.evaluate(Action("file_delete", "x", {}))
    assert d.decision == "REQUIRE_APPROVAL"
    assert any("default-deny" in r for r in d.reasons)


def test_missing_required_attribute_fails_closed():
    # The caller did not say whether the records are in the user's scope.
    e = make()
    d = e.evaluate(Action("data_access", "x", {"accesses_sensitive_data": True}))
    assert d.decision == "REQUIRE_APPROVAL"
    assert any("missing: outside_user_scope" in r for r in d.reasons)


def test_breaker_cannot_be_reset_by_interleaving():
    e = make()
    bad = Action("config_change", "x", {"touches_production": True, "is_destructive": True})
    safe = Action("passive_scan", "x", {})
    for a in [bad, safe, bad, safe, bad]:
        e.evaluate(a)
    assert e.tripped
