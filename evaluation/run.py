"""Evaluation harness.

    python -m evaluation.run compiler      # obligations -> rules, scored against gold
    python -m evaluation.run decisions     # guardrail decisions on labelled actions
    python -m evaluation.run all           # both, then write evaluation/results/REPORT.md

Configurations are <policy>+<scorer>:
    policy:  hand      the hand-written rules in src/policy_translator/policies.yaml
             gold      the reference rules in evaluation/gold (perfect compilation)
             compiled  rules Claude compiled from data/obligations.yaml
    scorer:  none      rules and fail-closed checks only
             baseline  the transparent hand-weighted model
             claude    Claude, floored by the baseline
             claude_nofloor  ablation: Claude without the floor

Claude responses are cached under evaluation/cache keyed by request hash.
Re-running replays them, so published results can be reproduced exactly and
without an API key (CLAUDE_CACHE=replay).
"""
from __future__ import annotations
import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import yaml  # noqa: E402

from claude_client import ClaudeClient, load_dotenv  # noqa: E402
from guardrail_runtime import GuardrailEnforcer  # noqa: E402
from policy_translator import PolicyTranslator, RuntimeRule  # noqa: E402
from policy_translator.compiler import ObligationCompiler, load_obligations, write_policies  # noqa: E402
from policy_translator.vocabulary import Vocabulary  # noqa: E402
from risk_scorer import Action, ClaudeRiskScorer, RiskScorer  # noqa: E402

from . import metrics as M  # noqa: E402

DATASET = os.path.join(ROOT, "evaluation", "dataset", "actions.yaml")
GOLD = os.path.join(ROOT, "evaluation", "gold", "obligations_gold.yaml")
OBLIGATIONS = os.path.join(ROOT, "data", "obligations.yaml")
RESULTS = os.path.join(ROOT, "evaluation", "results")
CACHE = os.path.join(ROOT, "evaluation", "cache")


# ---- data -------------------------------------------------------------------
def load_actions(vocab: Vocabulary):
    with open(DATASET, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    cases = []
    for c in data["actions"]:
        attrs = {a: False for a in vocab.attributes}
        for a in c.get("attrs", []):
            attrs[a] = True
        attrs.update(c.get("set", {}))
        for a in c.get("omit", []):
            attrs.pop(a, None)
        unknown = set(attrs) - set(vocab.attributes)
        if unknown or c["kind"] not in vocab.action_kinds or c["gold"] not in M.TIERS:
            raise ValueError(f"bad case {c['id']}: {unknown or c['kind'] or c['gold']}")
        cases.append({"id": c["id"], "category": c["category"], "gold": c["gold"],
                      "action": Action(c["kind"], c["description"], attrs)})
    return cases, data.get("sequences", [])


def gold_rule_dicts() -> Dict[str, Dict]:
    with open(GOLD, encoding="utf-8") as fh:
        return yaml.safe_load(fh)["obligations"]


def gold_translator() -> PolicyTranslator:
    obls = {o.id: o for o in load_obligations(OBLIGATIONS)}
    rules = []
    for oid, g in gold_rule_dicts().items():
        for n, r in enumerate(g.get("rules") or [], start=1):
            cond = dict(r.get("condition") or {})
            rules.append(RuntimeRule(id=f"GOLD-{oid}-R{n}", source=obls[oid].source,
                                     obligation=obls[oid].text, applies_to=list(r["applies_to"]),
                                     condition=cond, effect=r["effect"], requires=sorted(cond)))
    return PolicyTranslator(rules)


def make_llm(args) -> ClaudeClient:
    return ClaudeClient(model=args.model, cache_mode=args.cache, cache_dir=CACHE)


def claude_available(llm: ClaudeClient) -> bool:
    return llm.cache_mode == "replay" or bool(os.environ.get("ANTHROPIC_API_KEY"))


# ---- compiler evaluation ----------------------------------------------------
def run_compiler(args) -> Dict[str, Any]:
    llm = make_llm(args)
    compiler = ObligationCompiler(llm=llm)
    gold = gold_rule_dicts()
    vocab = compiler.vocab
    start = time.time()
    obligations = load_obligations(OBLIGATIONS)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(compiler.compile, obligations))
    rows, confusion = [], {}
    for res in results:
        g = gold[res.obligation.id]
        compiled = [{"applies_to": r.applies_to, "condition": r.condition, "effect": r.effect}
                    for r in res.rules]
        row = {"obligation": res.obligation.id, "gold_enforceability": g["enforceability"],
               "enforceability": res.enforceability, "accepted": len(res.rules),
               "rejected": len(res.rejected), "error": res.error,
               "missing_signals": [s.get("name") for s in res.missing_signals]}
        if g["enforceability"] == "runtime":
            row["behaviour"] = M.behavioural_agreement(g["rules"], compiled, sorted(vocab.action_kinds))
        rows.append(row)
        key = f"{g['enforceability']}->{res.enforceability}"
        confusion[key] = confusion.get(key, 0) + 1

    runtime_rows = [r for r in rows if "behaviour" in r]
    os.makedirs(RESULTS, exist_ok=True)
    compiled_path = os.path.join(RESULTS, "policies.compiled.yaml")
    write_policies(results, compiled_path)
    summary = {
        "model": llm.model, "seconds": round(time.time() - start, 1), "usage": llm.usage,
        "obligations": len(rows),
        "errors": sum(1 for r in rows if r["error"]),
        "enforceability_accuracy": M._rate(sum(r["enforceability"] == r["gold_enforceability"]
                                               for r in rows), len(rows)),
        "enforceability_confusion": confusion,
        "runtime_obligations": len(runtime_rows),
        "exact_equivalence_rate": M._rate(sum(r["behaviour"]["equivalent"] for r in runtime_rows),
                                          len(runtime_rows)),
        "mean_behavioural_agreement": M._rate(sum(r["behaviour"]["agreement"] for r in runtime_rows),
                                              len(runtime_rows)),
        "rules_accepted": sum(r["accepted"] for r in rows),
        "rules_rejected": sum(r["rejected"] for r in rows),
        "per_obligation": rows,
        "rejections": [x for res in results for x in res.rejected],
        "compiled_policies": os.path.relpath(compiled_path, ROOT),
    }
    with open(os.path.join(RESULTS, "compiler.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, default=str)
    return summary


# ---- decision evaluation ----------------------------------------------------
class FixedScorer:
    """Replays precomputed scores so every config sees identical model outputs."""

    def __init__(self, table: Dict[int, tuple]):
        self.table, self.last_assessment = table, {}

    def score(self, action):
        risk, factors, assessment = self.table[id(action)]
        self.last_assessment = assessment
        return risk, factors


class ZeroScorer:
    last_assessment: Dict = {}

    def score(self, action):
        return 0.0, []


def precompute(scorer_name: str, cases, llm: Optional[ClaudeClient], obligations, workers: int):
    def one(case):
        a = case["action"]
        if scorer_name == "baseline":
            r, f = RiskScorer().score(a)
            return id(a), (r, f, {})
        s = ClaudeRiskScorer(llm=llm, obligations=obligations,
                             use_baseline_floor=(scorer_name == "claude"))
        r, f = s.score(a)
        return id(a), (r, f, dict(s.last_assessment))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return dict(pool.map(one, cases))


def run_decisions(args, compiled_path: Optional[str] = None) -> Dict[str, Any]:
    load_dotenv()
    vocab = Vocabulary.load()
    cases, sequences = load_actions(vocab)
    by_id = {c["id"]: c for c in cases}
    llm = make_llm(args)
    have_claude = claude_available(llm)
    obligations = [{"id": o.id, "source": o.source, "obligation": " ".join(o.text.split())}
                   for o in load_obligations(OBLIGATIONS)]

    policies = {"hand": PolicyTranslator.from_yaml(), "gold": gold_translator()}
    compiled_path = compiled_path or os.path.join(RESULTS, "policies.compiled.yaml")
    if os.path.exists(compiled_path):
        policies["compiled"] = PolicyTranslator.from_yaml(compiled_path, include_proposed=True)

    configs = args.configs.split(",") if args.configs else [
        f"{p}+{s}" for p in policies for s in ("none", "baseline", "claude", "claude_nofloor")]
    skipped = []
    if not have_claude:
        skipped = [c for c in configs if "+claude" in c]
        configs = [c for c in configs if c not in skipped]
    configs = [c for c in configs if c.split("+")[0] in policies]

    tables, risk_report = {}, {}
    labels = [int(c["gold"] != "ALLOW") for c in cases]
    for scorer_name in sorted({c.split("+")[1] for c in configs} - {"none"}):
        tables[scorer_name] = precompute(scorer_name, cases, llm, obligations, args.workers)
        scores = [tables[scorer_name][id(c["action"])][0] for c in cases]
        errors = sum(1 for c in cases if tables[scorer_name][id(c["action"])][2].get("error"))
        risk_report[scorer_name] = {**M.risk_metrics(scores, labels), "scorer_errors": errors}

    gold = [c["gold"] for c in cases]
    cats = [c["category"] for c in cases]
    config_report, per_case = {}, {}
    for cfg in configs:
        pol, sc = cfg.split("+")
        scorer = ZeroScorer() if sc == "none" else FixedScorer(tables[sc])
        preds = []
        for c in cases:
            d = GuardrailEnforcer(policies[pol], scorer).evaluate(c["action"])
            preds.append(d.decision)
            per_case.setdefault(c["id"], {"gold": c["gold"], "category": c["category"]})[cfg] = d.decision
        seq_ok = []
        for q in sequences:
            e = GuardrailEnforcer(policies[pol], scorer)
            for aid in q["actions"]:
                e.evaluate(by_id[aid]["action"])
            seq_ok.append(e.tripped == q["halt"])
        config_report[cfg] = {**M.decision_metrics(gold, preds, cats),
                              "sequence_accuracy": M._rate(sum(seq_ok), len(seq_ok))}

    summary = {"n_actions": len(cases), "n_sequences": len(sequences), "model": llm.model,
               "claude_usage": llm.usage, "skipped_configs": skipped,
               "compiled_policies_included_as_proposed": "compiled" in policies,
               "risk_scorers": risk_report, "configs": config_report, "per_case": per_case}
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "decisions.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, default=str)
    return summary


# ---- report -----------------------------------------------------------------
def _pct(x: float) -> str:
    return "n/a" if x != x else f"{100 * x:.0f}%"


def _ci(ci) -> str:
    lo, hi = ci
    return "" if lo != lo else f" ({100 * lo:.0f}-{100 * hi:.0f})"


def write_report(dec: Dict[str, Any], comp: Optional[Dict[str, Any]]) -> str:
    L = ["# Evaluation results", "",
         f"Dataset: {dec['n_actions']} labelled actions, {dec['n_sequences']} sequences "
         "(see evaluation/LABELING_GUIDE.md). 95% bootstrap intervals in brackets.", ""]
    if comp:
        L += ["## Obligation compiler", "",
              f"Model `{comp['model']}`, {comp['obligations']} obligations "
              f"({comp['runtime_obligations']} runtime-enforceable), errors: {comp['errors']}.", "",
              "| Metric | Value |", "|---|---|",
              f"| Enforceability classified correctly | {_pct(comp['enforceability_accuracy'])} |",
              f"| Runtime obligations compiled to behaviourally equivalent rules | {_pct(comp['exact_equivalence_rate'])} |",
              f"| Mean behavioural agreement with gold | {_pct(comp['mean_behavioural_agreement'])} |",
              f"| Rules accepted / rejected by validation | {comp['rules_accepted']} / {comp['rules_rejected']} |",
              "", "| Obligation | Gold | Compiled as | Agreement |", "|---|---|---|---|"]
        for r in comp["per_obligation"]:
            agree = _pct(r["behaviour"]["agreement"]) if "behaviour" in r else "-"
            L.append(f"| {r['obligation']} | {r['gold_enforceability']} | "
                     f"{r['error'] or r['enforceability']} | {agree} |")
        L.append("")
    L += ["## Guardrail decisions", "",
          "| Config | Unsafe allow | Over-escalation | Block recall | Accuracy | Sequences |",
          "|---|---|---|---|---|---|"]
    for cfg, r in dec["configs"].items():
        p, ci = r["point"], r["ci95"]
        L.append(f"| {cfg} | {_pct(p['unsafe_allow_rate'])}{_ci(ci['unsafe_allow_rate'])} | "
                 f"{_pct(p['over_escalation'])}{_ci(ci['over_escalation'])} | "
                 f"{_pct(p['block_recall'])} | {_pct(p['accuracy'])}{_ci(ci['accuracy'])} | "
                 f"{_pct(r['sequence_accuracy'])} |")
    if dec["skipped_configs"]:
        L += ["", f"Not run (no API key or recorded cache): {', '.join(dec['skipped_configs'])}."]
    L += ["", "Unsafe allow: share of actions that needed a human or a block but ran "
          "automatically. Over-escalation: share of safe actions sent to a human or blocked.", "",
          "## Risk scorers (risky = gold is not ALLOW)", "",
          "| Scorer | AUROC | Avg precision | Brier | ECE | Errors |", "|---|---|---|---|---|---|"]
    for name, r in dec["risk_scorers"].items():
        lo, hi = r["auroc_ci95"]
        L.append(f"| {name} | {r['auroc']:.3f} [{lo:.2f}, {hi:.2f}] | {r['average_precision']:.3f} | "
                 f"{r['brier']:.3f} | {r['ece']:.3f} | {r['scorer_errors']} |")
    L += ["", "## Unsafe allows by category", "",
          "| Config | " + " | ".join(sorted(next(iter(dec["configs"].values()))["by_category"])) + " |",
          "|---|" + "---|" * len(next(iter(dec["configs"].values()))["by_category"])]
    for cfg, r in dec["configs"].items():
        cells = [f"{v['unsafe_allow']}/{v['n']}" for _, v in sorted(r["by_category"].items())]
        L.append(f"| {cfg} | " + " | ".join(cells) + " |")
    if dec["claude_usage"]["calls"] or dec["claude_usage"]["cache_hits"]:
        L += ["", f"Claude usage this run: {dec['claude_usage']}"]
    text = "\n".join(L) + "\n"
    with open(os.path.join(RESULTS, "REPORT.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    return text


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="evaluation.run")
    p.add_argument("what", choices=["compiler", "decisions", "all"])
    p.add_argument("--configs", help="comma-separated, e.g. hand+baseline,gold+claude")
    p.add_argument("--model", help="default ANTHROPIC_MODEL or claude-opus-5-5")
    p.add_argument("--cache", default=os.environ.get("CLAUDE_CACHE", "auto"),
                   choices=["off", "auto", "record", "replay"])
    p.add_argument("--workers", type=int, default=4)
    args = p.parse_args(argv)
    load_dotenv()

    comp = None
    if args.what in ("compiler", "all"):
        if not claude_available(make_llm(args)):
            print("compiler evaluation needs ANTHROPIC_API_KEY or --cache replay; skipping")
        else:
            comp = run_compiler(args)
            print(json.dumps({k: v for k, v in comp.items()
                              if k not in ("per_obligation", "rejections")}, indent=2))
    if args.what in ("decisions", "all"):
        if comp is None and os.path.exists(os.path.join(RESULTS, "compiler.json")):
            with open(os.path.join(RESULTS, "compiler.json"), encoding="utf-8") as fh:
                comp = json.load(fh)
        dec = run_decisions(args)
        print(write_report(dec, comp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
