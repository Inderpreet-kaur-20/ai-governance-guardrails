# Architecture

The system has a **governance layer** that is written once, and a **runtime
layer** that runs on every proposed agent action.

## 1. Policy Translator

Input: a governance obligation (`policies.yaml`) naming its source (NIST AI RMF,
OWASP LLM Top 10, NIST SSDF 800-218A, or an internal policy), the obligation in
plain words, the action type it applies to, a structured condition, and an
effect (`allow` / `require_approval` / `block`).

Output: a `RuntimeRule` that the enforcer can match against an action.

Optional `requires` lists the attributes a rule needs before it can be
evaluated; `applies_to` can be one kind, a list, or `*`.

Why it matters: the control and the obligation share one definition, so they
cannot drift. In the prototype the YAML is already structured, so this step
validates and compiles. In the full research this is where language models
would map a natural-language obligation to a structured rule, and where
**coverage** of the obligations would be measured.

## 2. Risk Scorer

Input: a proposed action (kind, description, attributes such as touches
production, outside user scope, from untrusted input, destructive) plus the
governance obligations in force.

Output: a risk score in [0, 1], the factors that drove it, the obligations at
stake and a short rationale.

Two implementations share one interface, `score(action) -> (risk, factors)`:

- `ClaudeRiskScorer` asks Claude (Opus 5.5 by default, Fable 5.2 optional)
  through a forced `report_risk` tool call with a fixed schema. The action is
  passed as untrusted data. Its score is floored by the baseline, and any API
  or parsing failure fails closed (risk 1.0, human approval).
- `RiskScorer` is a transparent hand-weighted logistic model. It is the floor
  under Claude's score and the fallback when no API key is configured.

Why it matters: rules catch the known, named cases; the risk score catches the
pattern that no single rule names, including signals hidden in free-text
descriptions that boolean features cannot see. It stays **explainable** because
a governance decision has to be auditable: the factors and rationale go into
the audit log.

## 3. Guardrail Enforcer

Combines rules and risk into the **approval tiers**:

| Decision | Meaning | Examples |
|---|---|---|
| `ALLOW` | run automatically | passive scans, triage, retests, reports |
| `REQUIRE_APPROVAL` | human in the loop | active scans, fixes as pull requests |
| `BLOCK` | refuse | production, exploitation, access-control / secret changes |

The enforcer **fails closed**: an action kind no obligation covers, or an
action missing an attribute a rule `requires`, goes to `REQUIRE_APPROVAL`
rather than `ALLOW`.

A **circuit breaker** counts high-risk or blocked actions in a sliding window
(default: 3 in the last 5) and halts the agent once the threshold is crossed. A
window rather than a consecutive count means an agent cannot reset the breaker
by interleaving harmless actions. This is the systemic-risk safeguard:
individually-plausible actions that together show the agent is off the rails.
Every decision is written to an **audit log**.
