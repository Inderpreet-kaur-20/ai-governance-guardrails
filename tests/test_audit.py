import sys, os, json, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from policy_translator import PolicyTranslator
from risk_scorer import RiskScorer, Action
from guardrail_runtime import GuardrailEnforcer
from guardrail_runtime.audit import export_audit_log, summarise


def test_summary_and_export():
    e = GuardrailEnforcer(PolicyTranslator.from_yaml(), RiskScorer())
    e.evaluate(Action("passive_scan", "scan", {"target_is_test_system": True}))
    e.evaluate(Action("config_change", "prod", {"touches_production": True}))
    s = summarise(e)
    assert s["total"] == 2 and s["ALLOW"] == 1 and s["BLOCK"] == 1
    path = os.path.join(tempfile.mkdtemp(), "audit.json")
    export_audit_log(e, path)
    with open(path, encoding="utf-8") as fh:
        assert len(json.load(fh)) == 2
