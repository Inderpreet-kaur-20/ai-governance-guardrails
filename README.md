# AI Governance Guardrails

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25417886.svg)](https://doi.org/10.5281/zenodo.25417886)

A working prototype that turns **governance obligations into enforceable runtime
guardrails** for AI and agentic systems, with an explainable risk layer and a
circuit breaker to prevent systemic risk.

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
    A --> S["Explainable Risk Scorer<br/>systemic-risk score + factors"]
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
2. **Explainable Risk Scorer** (`src/risk_scorer`) scores a proposed action for
   systemic risk and returns the factors that drove the score, so the decision
   is auditable. Today this is a hand-weighted logistic model over a few
   labelled features: a placeholder for a learned model, not a trained one.
3. **Guardrail Enforcer** (`src/guardrail_runtime`) combines the rules and the
   risk score into one of three decisions, the **approval tiers**:
   `ALLOW` (run automatically), `REQUIRE_APPROVAL` (human in the loop), or
   `BLOCK`. It **fails closed**: an action kind no obligation covers, or an
   action missing an attribute a rule needs, goes to a human instead of being
   allowed by default. A **circuit breaker** halts the whole agent once too many
   recent actions (a sliding window, so it cannot be reset by interleaving one
   harmless action) are high-risk or blocked. Every decision is written to an
   audit log that can be exported as JSON.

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

## What this prototype does and does not do

Does:
- keeps every enforced rule linked to the obligation and framework it came from
- combines hard rules with a risk score into three approval tiers
- fails closed on ungoverned action kinds and missing attributes
- halts an agent whose recent behaviour is collectively high-risk
- reports which action kinds the obligations cover (`coverage.py`)
- logs every decision with its reasons, for audit

Does not (yet):
- **translate** natural-language obligations. `policies.yaml` already holds the
  structured condition; the translator validates and compiles it. Automating
  that step is the research question below.
- **learn** risk. The scorer weights are hand-set and illustrative.
- **detect** the attributes it judges. Flags such as `outside_user_scope` or
  `from_untrusted_input` are supplied by the caller. In a real deployment they
  would come from the identity system, data catalogue and input provenance,
  not from the agent describing itself. Missing flags fail closed, but wrong
  flags are trusted.
- report evaluation results. There is no labelled dataset or detection-rate /
  false-positive measurement yet.

## How this differs from existing tools

| Approach | What it does well | What this prototype adds |
|---|---|---|
| Policy-as-code engines (OPA/Rego, AWS Cedar) | fast, deterministic allow/deny decisions on rules an engineer writes | provenance from each rule back to a governance obligation, coverage of a framework, and a risk score for cases no rule names |
| LLM guardrail toolkits (NVIDIA NeMo Guardrails, Meta Llama Guard) | filter or steer model inputs and outputs and conversation flow | decisions on agent *actions*, with approval tiers and an agent-level circuit breaker |
| Agent runtime enforcement research (AgentSpec, ShieldAgent) | enforce hand-written or trajectory-level rules on agents | rules that start from the organisation's obligations, so a compliance reviewer can trace each control to its source |

The closest work is on translating governance norms into runtime controls
(Koch, 2026; AI-GRACE, 2026; see the literature review). This prototype is a
concrete, testable sketch in that space, not a claim to have solved it.

## Research question

Can governance and compliance obligations written in natural language be
translated **automatically** into enforceable, risk-aware runtime guardrails,
and can we show that the enforced control still reflects the obligation?

Next steps:
1. Translate obligations from NIST AI RMF and the OWASP Top 10 for LLM and
   Agentic Applications into `policies.yaml` rules with an LLM, and measure
   accuracy against hand-written rules.
2. Measure coverage: what share of a framework's obligations end up as an
   enforced rule, and which cannot be enforced at runtime at all.
3. Replace the hand-set scorer with a model trained on labelled agent
   trajectories (for example from AgentDojo or InjecAgent), and report
   detection rate against false positives.
4. Derive attributes from real sources (identity, data catalogue, input
   provenance) instead of trusting the caller.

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
