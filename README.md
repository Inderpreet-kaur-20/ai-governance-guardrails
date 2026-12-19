# AI Governance Guardrails

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25417886.svg)](https://doi.org/10.5281/zenodo.25417886)

A working prototype that turns **governance obligations into enforceable runtime
guardrails** for AI and agentic systems, with an ML risk layer and a circuit
breaker to prevent systemic risk.

This is a research prototype in cybersecurity, AI governance and machine
learning. It is small and readable on purpose: it shows the architecture end to
end, not a production system.

## The problem

Organisations write security and compliance rules (access-control policy, NIST
AI RMF, OWASP, the Secure Software Development Framework) and then, separately,
bolt technical controls onto their AI systems. The two drift apart. When an LLM
sits between a user and company data, a rule that lives only on paper does not
stop the model returning records the user was never allowed to see, or an agent
taking an unsafe action. This project closes that gap: one place to express an
obligation, compiled into a control that is actually enforced at runtime, with a
link back to the obligation so the two cannot drift.

## Architecture

```mermaid
flowchart LR
  subgraph GOV["Governance layer (write once)"]
    P["Governance & compliance obligations<br/>NIST AI RMF · OWASP LLM Top 10<br/>NIST SSDF 800-218A · internal policy"]
  end
  P --> T["Policy Translator<br/>obligation to machine-enforceable rule<br/>(keeps a link back to the source)"]

  subgraph RUN["Runtime layer (every proposed action)"]
    A["Proposed agent action<br/>scan · data access · tool call · config change"]
    A --> S["ML Risk Scorer<br/>systemic-risk score + factors"]
    T --> E["Guardrail Enforcer<br/>combine rules + risk"]
    S --> E
    E -->|allow| OK["Run automatically<br/>passive scan · triage · retest"]
    E -->|require approval| H["Human-in-the-loop<br/>active scan · PR fix"]
    E -->|block| X["Refuse<br/>production · access-control · secrets"]
    E --> CB["Circuit breaker<br/>halt after N high-risk actions"]
  end
  E --> L["Audit log"]
```

Three components:

1. **Policy Translator** (`src/policy_translator`) reads governance obligations
   from `policies.yaml` and compiles each into a `RuntimeRule` that the enforcer
   can apply. Every rule keeps a reference to its source obligation.
2. **ML Risk Scorer** (`src/risk_scorer`) scores a proposed action for systemic
   risk and returns the factors that drove the score, so the decision is
   auditable. (A transparent weighted model stands in for a trained model.)
3. **Guardrail Enforcer** (`src/guardrail_runtime`) combines the rules and the
   risk score into one of three decisions, the **approval tiers**:
   `ALLOW` (run automatically), `REQUIRE_APPROVAL` (human in the loop), or
   `BLOCK`. A **circuit breaker** halts the whole agent after N consecutive
   high-risk actions, and every decision is written to an audit log.

## Run it

```bash
pip install -r requirements.txt
python examples/end_to_end_demo.py   # watch obligations become runtime decisions
python -m pytest -q                  # run the tests
```

The demo runs a sequence of actions a security-testing agent might propose
(passive scan, data access, active scan, an injected tool call, an
out-of-scope data return, a production change) and shows each decision, the
governance source behind it, and the circuit breaker tripping.

## How this maps to the research

See `docs/LITERATURE_REVIEW.md` for the field this sits in and the gap it
targets. In short: governance frameworks and technical guardrails exist as
two separate worlds, and automatically translating governance obligations into
enforceable, risk-aware runtime guardrails is still an open problem.

## Structure

```
src/policy_translator/   obligation -> enforceable rule (+ policies.yaml)
src/risk_scorer/         explainable risk score for a proposed action
src/guardrail_runtime/   enforcer with approval tiers + circuit breaker
examples/                end-to-end demo
tests/                   unit tests
docs/                    architecture and literature review
```

Author: Inderpreet Kaur
