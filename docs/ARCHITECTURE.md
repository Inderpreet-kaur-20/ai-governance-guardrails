# Architecture

The system has a **governance layer** that is written once, and a **runtime
layer** that runs on every proposed agent action.

## 1. Obligations to rules

**Vocabulary** (`vocabulary.yaml`): the action kinds and boolean attributes
the runtime can observe, each with the trusted system it must come from. It
bounds what any rule, hand-written or compiled, may refer to.

**Compiler** (`compiler.py`): for each plain-English obligation, Claude
classifies enforceability (`runtime`, `needs_new_signal`, `not_runtime`) and
emits rules through a forced tool call whose JSON schema is generated from the
vocabulary. Code then re-validates every rule, derives `requires` from the
condition, rejects wildcard `allow`, and executes each rule against its own
witness cases. Accepted rules carry the obligation id, the SHA-256 of the
obligation text and the compiling model, and are written as
`status: proposed`.

**Review and drift** (`cli.py`): a reviewer approves or rejects proposed
rules; only `approved` rules are enforced. `drift` re-hashes current
obligation texts and flags rules compiled from wording that has since changed.

**Loader** (`translator.py`): loads one or more rule files, validates every
rule against the vocabulary (a typo fails loudly instead of creating a rule
that never fires), rejects duplicate ids, and matches rules to actions.

Rule semantics: a rule fires when the action kind is in `applies_to` (or
`*`) and every attribute in `condition` equals the given value. Disjunction is
several rules. The enforcer takes the most restrictive effect among fired
rules.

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
