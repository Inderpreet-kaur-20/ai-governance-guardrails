"""Command line for the obligation compiler and its review workflow.

    python -m policy_translator.cli compile data/obligations.yaml -o policies.compiled.yaml
    python -m policy_translator.cli review  policies.compiled.yaml
    python -m policy_translator.cli approve policies.compiled.yaml RULE-ID [RULE-ID ...] --reviewer NAME
    python -m policy_translator.cli drift   policies.compiled.yaml data/obligations.yaml

Run from the repo root with `pip install -e .` done, or with PYTHONPATH=src.
"""
from __future__ import annotations
import argparse
import datetime as _dt
import json
import sys

import yaml

from claude_client import ClaudeClient
from .compiler import ObligationCompiler, load_obligations, write_policies
from .translator import PolicyTranslator


def cmd_compile(args) -> int:
    llm = ClaudeClient(model=args.model, cache_mode=args.cache)
    compiler = ObligationCompiler(llm=llm)
    results = []
    for obl in load_obligations(args.obligations):
        res = compiler.compile(obl)
        results.append(res)
        flag = "ERROR" if res.error else res.enforceability
        print(f"{obl.id:<28} {flag:<17} accepted={len(res.rules)} rejected={len(res.rejected)}"
              + (f"  {res.error}" if res.error else ""))
    write_policies(results, args.output)
    report = {"model": llm.model, "usage": llm.usage,
              "obligations": [r.summary() for r in results]}
    report_path = args.report or args.output.rsplit(".", 1)[0] + ".report.json"
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\nwrote {args.output} (all rules status: proposed) and {report_path}")
    print(f"usage: {llm.usage}")
    return 1 if any(r.error for r in results) else 0


def cmd_review(args) -> int:
    with open(args.policies, encoding="utf-8") as fh:
        rules = (yaml.safe_load(fh) or {}).get("policies", [])
    for r in rules:
        print(f"[{r.get('status', 'approved'):<8}] {r['id']:<26} {r['effect']:<16} "
              f"{','.join(r['applies_to']) if isinstance(r['applies_to'], list) else r['applies_to']:<24} "
              f"{r.get('condition') or '{}'}")
        if r.get("rationale"):
            print(f"{'':12}why: {r['rationale']}")
    return 0


def cmd_approve(args) -> int:
    with open(args.policies, encoding="utf-8") as fh:
        text = fh.read()
    header = "".join(line + "\n" for line in text.splitlines() if line.startswith("#"))
    data = yaml.safe_load(text) or {}
    wanted, found = set(args.rule_ids), set()
    stamp = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    for r in data.get("policies", []):
        if r["id"] in wanted:
            r["status"] = "rejected" if args.reject else "approved"
            r["reviewed_by"], r["reviewed_at"] = args.reviewer, stamp
            found.add(r["id"])
    missing = wanted - found
    if missing:
        print(f"unknown rule ids: {sorted(missing)}", file=sys.stderr)
        return 1
    with open(args.policies, "w", encoding="utf-8") as fh:
        fh.write(header)
        yaml.safe_dump(data, fh, sort_keys=False, allow_unicode=True, width=100)
    print(f"{'rejected' if args.reject else 'approved'}: {sorted(found)}")
    return 0


def cmd_drift(args) -> int:
    translator = PolicyTranslator.from_yaml(args.policies, include_proposed=True)
    current = {o.id: o.text for o in load_obligations(args.obligations)}
    findings = translator.check_drift(current)
    for f in findings:
        print(f"{f['rule']:<26} {f['obligation']:<28} {f['finding']}")
    print("no drift" if not findings else f"{len(findings)} rule(s) out of date: recompile and re-review")
    return 1 if findings else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="policy_translator.cli")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("compile", help="compile obligations into proposed rules with Claude")
    c.add_argument("obligations")
    c.add_argument("-o", "--output", default="policies.compiled.yaml")
    c.add_argument("--report")
    c.add_argument("--model", help="default from ANTHROPIC_MODEL or claude-opus-5-5")
    c.add_argument("--cache", choices=["off", "auto", "record", "replay"])
    c.set_defaults(func=cmd_compile)

    r = sub.add_parser("review", help="list rules with status and rationale")
    r.add_argument("policies")
    r.set_defaults(func=cmd_review)

    a = sub.add_parser("approve", help="approve (or --reject) proposed rules")
    a.add_argument("policies")
    a.add_argument("rule_ids", nargs="+")
    a.add_argument("--reviewer", required=True)
    a.add_argument("--reject", action="store_true")
    a.set_defaults(func=cmd_approve)

    d = sub.add_parser("drift", help="flag rules whose obligation text has changed")
    d.add_argument("policies")
    d.add_argument("obligations")
    d.set_defaults(func=cmd_drift)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
