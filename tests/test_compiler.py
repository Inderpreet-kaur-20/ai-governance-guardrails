"""Obligation compiler: validation, witnesses, provenance, review gate, drift."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from types import SimpleNamespace
import yaml
from claude_client import ClaudeClient
from policy_translator import PolicyTranslator
from policy_translator.compiler import ObligationCompiler, Obligation, write_policies
from policy_translator.translator import obligation_hash
from policy_translator import cli


class FakeSDK:
    def __init__(self, out):
        self.out, self.calls = out, []
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        block = SimpleNamespace(type="tool_use", name="emit_rules", input=self.out)
        return SimpleNamespace(content=[block], usage=SimpleNamespace(input_tokens=10, output_tokens=5))


OBL = Obligation("OBL-NO-PROD-CONFIG", "Change-management policy",
                 "Agents may not make configuration changes to production systems.")
GOOD_RULE = {"applies_to": ["config_change"], "condition": {"touches_production": True},
             "effect": "block", "rationale": "may not ... production",
             "must_trigger": [{"touches_production": True}],
             "must_not_trigger": [{"touches_production": False}]}


def compile_with(out, obl=OBL, tmp=None):
    sdk = FakeSDK(out)
    c = ObligationCompiler(llm=ClaudeClient(client=sdk, cache_dir=tmp, cache_mode="off"))
    return c.compile(obl), sdk


def test_valid_rule_is_accepted_with_provenance():
    res, sdk = compile_with({"enforceability": "runtime", "enforceability_reason": "per action",
                             "rules": [GOOD_RULE], "missing_signals": []})
    assert res.error is None and len(res.rules) == 1 and not res.rejected
    r = res.rules[0]
    assert r.status == "proposed" and r.origin == "compiled"
    assert r.requires == ["touches_production"]
    assert r.obligation_sha256 == obligation_hash(OBL.text)
    assert r.compiled_by == "claude-opus-5-5"
    call = sdk.calls[0]
    assert call["tool_choice"] == {"type": "tool", "name": "emit_rules"}
    # schema is constrained by the vocabulary
    props = call["tools"][0]["input_schema"]["properties"]["rules"]["items"]["properties"]
    assert props["condition"]["additionalProperties"] is False
    assert "touches_production" in props["condition"]["properties"]


def test_unknown_attribute_rejected():
    bad = dict(GOOD_RULE, condition={"is_prod": True}, must_trigger=[{"is_prod": True}],
               must_not_trigger=[{"is_prod": False}])
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [bad], "missing_signals": []})
    assert not res.rules and "unknown attribute" in str(res.rejected)


def test_rule_contradicting_its_witness_is_rejected():
    bad = dict(GOOD_RULE, must_trigger=[{"touches_production": False}])
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [bad], "missing_signals": []})
    assert not res.rules and "did not fire" in str(res.rejected)


def test_condition_without_negative_witness_is_rejected():
    bad = dict(GOOD_RULE, must_not_trigger=[])
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [bad], "missing_signals": []})
    assert not res.rules


def test_wildcard_allow_is_rejected_and_allow_is_flagged():
    wild = {"applies_to": ["*"], "condition": {}, "effect": "allow", "rationale": "",
            "must_trigger": [{}], "must_not_trigger": []}
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [wild], "missing_signals": []})
    assert not res.rules and "wildcard allow" in str(res.rejected)
    ok = dict(wild, applies_to=["passive_scan"])
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [ok], "missing_signals": []})
    assert len(res.rules) == 1 and any("removes default-deny" in w for w in res.warnings)


def test_not_runtime_discards_rules():
    res, _ = compile_with({"enforceability": "not_runtime", "enforceability_reason": "training",
                           "rules": [GOOD_RULE], "missing_signals": []})
    assert res.enforceability == "not_runtime" and not res.rules and res.warnings


def test_duplicates_dropped():
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [GOOD_RULE, GOOD_RULE], "missing_signals": []})
    assert len(res.rules) == 1


def test_api_error_reported_not_guessed():
    class Boom:
        messages = None
    sdk = SimpleNamespace(messages=SimpleNamespace(create=lambda **k: (_ for _ in ()).throw(RuntimeError("401"))))
    c = ObligationCompiler(llm=ClaudeClient(client=sdk, cache_mode="off"))
    res = c.compile(OBL)
    assert res.enforceability == "error" and "401" in res.error and not res.rules


def test_proposed_rules_not_enforced_until_approved_then_drift(tmp_path):
    res, _ = compile_with({"enforceability": "runtime", "enforceability_reason": "",
                           "rules": [GOOD_RULE], "missing_signals": []})
    path = str(tmp_path / "compiled.yaml")
    write_policies([res], path)
    assert PolicyTranslator.from_yaml(path).rules == []
    assert len(PolicyTranslator.from_yaml(path, include_proposed=True).rules) == 1

    rule_id = res.rules[0].id
    assert cli.main(["approve", path, rule_id, "--reviewer", "tester"]) == 0
    t = PolicyTranslator.from_yaml(path)
    assert [r.id for r in t.rules] == [rule_id]
    assert yaml.safe_load(open(path))["policies"][0]["reviewed_by"] == "tester"

    assert t.check_drift({OBL.id: OBL.text}) == []
    assert t.check_drift({OBL.id: OBL.text + " Except on Fridays."})[0]["finding"].startswith("obligation text changed")
    assert t.check_drift({})[0]["finding"] == "obligation removed"


def test_cache_replays_without_network(tmp_path):
    out = {"enforceability": "runtime", "enforceability_reason": "", "rules": [GOOD_RULE],
           "missing_signals": []}
    sdk = FakeSDK(out)
    live = ClaudeClient(client=sdk, cache_mode="record", cache_dir=str(tmp_path))
    ObligationCompiler(llm=live).compile(OBL)
    assert live.usage["calls"] == 1 and live.usage["input_tokens"] == 10

    offline = ClaudeClient(cache_mode="replay", cache_dir=str(tmp_path))  # no key, no SDK
    res = ObligationCompiler(llm=offline).compile(OBL)
    assert len(res.rules) == 1 and offline.usage == {"calls": 0, "cache_hits": 1,
                                                     "input_tokens": 0, "output_tokens": 0}
    miss = ObligationCompiler(llm=offline).compile(Obligation("X", "s", "something else"))
    assert "CacheMiss" in miss.error


def test_hand_policies_validate_against_vocabulary():
    t = PolicyTranslator.from_yaml()
    assert all(r.origin == "manual" for r in t.rules)


def test_invalid_hand_rule_fails_loudly(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("policies:\n  - {id: X, source: s, applies_to: data_access, condition: {typo_attr: true}, effect: block}\n")
    try:
        PolicyTranslator.from_yaml(str(p))
    except ValueError as e:
        assert "unknown attribute" in str(e)
    else:
        raise AssertionError("expected ValueError")
