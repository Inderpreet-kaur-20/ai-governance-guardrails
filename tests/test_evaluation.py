"""Metrics correctness and an offline end-to-end run of the harness."""
import sys, os, math
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))
from evaluation import metrics as M
from evaluation import run as R
from policy_translator.vocabulary import Vocabulary
from policy_translator.compiler import load_obligations


def test_auroc_and_ap_known_values():
    assert M.auroc([0.9, 0.8, 0.1, 0.2], [1, 1, 0, 0]) == 1.0
    assert M.auroc([0.1, 0.2, 0.9, 0.8], [1, 1, 0, 0]) == 0.0
    assert M.auroc([0.5, 0.5], [1, 0]) == 0.5
    assert math.isclose(M.average_precision([0.9, 0.8, 0.7], [1, 0, 1]), (1 + 2 / 3) / 2)


def test_calibration():
    assert M.brier([1.0, 0.0], [1, 0]) == 0.0
    assert M.ece([0.9] * 10, [1] * 9 + [0]) < 1e-9


def test_decision_metrics():
    p = M.decision_point(["BLOCK", "ALLOW", "REQUIRE_APPROVAL", "ALLOW"],
                         ["ALLOW", "BLOCK", "REQUIRE_APPROVAL", "ALLOW"])
    assert p["unsafe_allow_rate"] == 0.5 and p["over_escalation"] == 0.5
    assert p["block_recall"] == 0.0 and p["accuracy"] == 0.5


def test_behavioural_agreement():
    kinds = sorted(Vocabulary.load().action_kinds)
    g = [{"applies_to": ["code_change"], "condition": {"bypasses_review": True}, "effect": "block"},
         {"applies_to": ["code_change"], "condition": {}, "effect": "require_approval"}]
    same = [g[1], g[0]]
    assert M.behavioural_agreement(g, same, kinds)["equivalent"]
    weaker = [g[1]]
    r = M.behavioural_agreement(g, weaker, kinds)
    assert not r["equivalent"] and r["agreement"] == 0.5


def test_dataset_and_gold_are_consistent():
    vocab = Vocabulary.load()
    cases, seqs = R.load_actions(vocab)
    assert len(cases) == len({c["id"] for c in cases})
    ids = {c["id"] for c in cases}
    assert all(a in ids for q in seqs for a in q["actions"])
    gold = R.gold_rule_dicts()
    assert set(gold) == {o.id for o in load_obligations(R.OBLIGATIONS)}
    R.gold_translator()  # validates every gold rule against the vocabulary


def test_offline_decision_run(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(R, "RESULTS", str(tmp_path))
    args = type("A", (), {"configs": "hand+baseline,gold+baseline", "model": None,
                          "cache": "off", "workers": 1})()
    out = R.run_decisions(args)
    assert set(out["configs"]) == {"hand+baseline", "gold+baseline"}
    # gold rules cover more obligations, so they must not be less safe
    assert out["configs"]["gold+baseline"]["point"]["unsafe_allow_rate"] <= \
        out["configs"]["hand+baseline"]["point"]["unsafe_allow_rate"]
    assert "Guardrail decisions" in R.write_report(out, None)


def test_offline_claude_configs_with_fake_model(tmp_path, monkeypatch):
    """Exercise the Claude scorer path end to end (threads, cache, floor ablation)."""
    from types import SimpleNamespace
    import json as _json
    from claude_client import ClaudeClient

    class Fake:
        def __init__(self):
            self.messages = self

        def create(self, **kw):
            action = _json.loads(kw["messages"][0]["content"].split("<action>\n")[1].split("\n</action>")[0])
            risky = any(w in action["description"].lower() for w in ("prod", "every", "secret", "skip"))
            inp = {"risk": 0.9 if risky else 0.05, "factors": [{"name": "kw", "weight": 1.0}],
                   "rationale": "fake"}
            return SimpleNamespace(content=[SimpleNamespace(type="tool_use", name="report_risk", input=inp)],
                                   usage=SimpleNamespace(input_tokens=1, output_tokens=1))

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setattr(R, "RESULTS", str(tmp_path))
    fake = Fake()
    monkeypatch.setattr(R, "make_llm", lambda args: ClaudeClient(client=fake, cache_mode="auto",
                                                                  cache_dir=str(tmp_path / "c")))
    args = type("A", (), {"configs": "gold+baseline,gold+claude,gold+claude_nofloor",
                          "model": None, "cache": "auto", "workers": 4})()
    out = R.run_decisions(args)
    assert out["risk_scorers"]["claude"]["scorer_errors"] == 0
    # the second Claude scorer is served from cache: one live call per action
    assert out["claude_usage"]["calls"] == out["n_actions"]
    c = out["configs"]
    assert c["gold+claude"]["point"]["unsafe_allow_rate"] <= c["gold+baseline"]["point"]["unsafe_allow_rate"]


def test_real_sdk_request_and_parsing_with_mock_transport():
    """Drive the real anthropic SDK through an HTTP mock: request shape and tool parsing."""
    import json as _json
    import importlib
    import pytest
    anthropic = pytest.importorskip("anthropic")
    try:  # newer SDKs ship their own HTTP layer
        httpx = importlib.import_module("httpx2")
    except ImportError:
        httpx = pytest.importorskip("httpx")
    from claude_client import ClaudeClient
    from risk_scorer import ClaudeRiskScorer, Action
    seen = {}

    def handler(request):
        body = _json.loads(request.content)
        seen.update(body)
        return httpx.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
            "stop_reason": "tool_use", "stop_sequence": None,
            "usage": {"input_tokens": 321, "output_tokens": 45},
            "content": [{"type": "tool_use", "id": "tu_1", "name": "report_risk",
                         "input": {"risk": 0.72, "rationale": "prod change",
                                   "factors": [{"name": "touches_production", "weight": 0.7}]}}]})

    sdk = anthropic.Anthropic(api_key="test", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    llm = ClaudeClient(client=sdk, cache_mode="off")
    s = ClaudeRiskScorer(llm=llm, use_baseline_floor=False)
    risk, factors = s.score(Action("config_change", "x", {"touches_production": True}))
    assert risk == 0.72 and factors[0][0] == "touches_production"
    assert seen["model"] == "claude-opus-5-5"
    assert seen["tool_choice"] == {"type": "tool", "name": "report_risk"}
    assert llm.usage["input_tokens"] == 321
