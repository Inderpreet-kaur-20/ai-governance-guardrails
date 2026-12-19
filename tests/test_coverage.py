import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from policy_translator import PolicyTranslator
from policy_translator.coverage import coverage_report


def test_coverage_flags_ungoverned_actions():
    t = PolicyTranslator.from_yaml()
    r = coverage_report(t, ["passive_scan", "data_access", "file_delete"])
    assert "file_delete" in r["uncovered"]
    assert "data_access" in r["covered"]
    assert 0 < r["coverage"] < 1
