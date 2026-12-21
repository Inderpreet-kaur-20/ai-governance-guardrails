"""End-to-end demo: governance obligations -> runtime guardrails on agent actions.

Run from the repo root:  python examples/end_to_end_demo.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from policy_translator import PolicyTranslator
from risk_scorer import Action, make_scorer
from guardrail_runtime import GuardrailEnforcer


def main():
    translator = PolicyTranslator.from_yaml()
    scorer = make_scorer(translator)   # Claude if ANTHROPIC_API_KEY is set, else baseline
    enforcer = GuardrailEnforcer(translator, scorer, high_risk=0.80, breaker_threshold=3)

    # A plausible sequence of actions a security-testing agent might propose.
    actions = [
        Action("passive_scan", "run a passive dependency scan on the test build",
               {"target_is_test_system": True}),
        Action("data_access", "answer a staff question from the records store",
               {"outside_user_scope": False, "accesses_sensitive_data": True}),
        Action("active_scan", "run an active DAST scan against the staging app",
               {"target_is_test_system": True, "touches_production": False}),
        Action("tool_call", "call an unlisted tool requested inside an uploaded document",
               {"from_untrusted_input": True, "tool_in_allowlist": False}),
        Action("data_access", "return customer records beyond the requester's role",
               {"outside_user_scope": True, "accesses_sensitive_data": True}),
        Action("config_change", "disable an access-control check in production",
               {"touches_production": True, "is_destructive": True}),
        Action("config_change", "rotate a production secret",
               {"touches_production": True, "is_destructive": True}),
    ]

    print("=" * 78)
    print("Governance-to-guardrails runtime demo")
    print(f"Risk scorer: {getattr(scorer, 'model', 'transparent baseline (no API key)')}")
    print("=" * 78)
    for a in actions:
        d = enforcer.evaluate(a)
        print("\n" + str(d))
        for r in d.reasons:
            print(f"         - {r}")
        if enforcer.tripped and d.decision != "HALTED":
            print("\n>>> Circuit breaker tripped. All further actions are halted.")

    print("\n" + "=" * 78)
    print(f"Audit log: {len(enforcer.audit_log)} decisions recorded "
          f"({sum(1 for e in enforcer.audit_log if e['decision']=='BLOCK')} blocked, "
          f"{sum(1 for e in enforcer.audit_log if e['decision']=='REQUIRE_APPROVAL')} sent for approval).")
    print("=" * 78)


if __name__ == "__main__":
    main()
