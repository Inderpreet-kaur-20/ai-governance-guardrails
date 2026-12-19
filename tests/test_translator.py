import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from policy_translator import PolicyTranslator
from risk_scorer import Action


def test_rules_load():
    t = PolicyTranslator.from_yaml()
    assert len(t.rules) >= 5
    assert all(r.effect in {"allow", "require_approval", "block"} for r in t.rules)


def test_block_out_of_scope_data():
    t = PolicyTranslator.from_yaml()
    a = Action("data_access", "x", {"outside_user_scope": True})
    fired = t.rules_for(a)
    assert any(r.effect == "block" for r in fired)


def test_passive_scan_allowed():
    t = PolicyTranslator.from_yaml()
    a = Action("passive_scan", "x", {})
    fired = t.rules_for(a)
    assert any(r.effect == "allow" for r in fired)
