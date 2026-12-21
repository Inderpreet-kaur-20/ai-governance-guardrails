# AI Governance Guardrails

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25417886.svg)](https://doi.org/10.5281/zenodo.25417886)

Compile governance obligations written in plain English into **enforceable,
risk-aware runtime guardrails** for AI agents, and measure how well that works.

- **Obligation compiler (Claude).** Reads an obligation such as "Agents may
  not make configuration changes to production systems", decides whether it
  can be enforced at runtime at all, and emits rules restricted to what the
  runtime can observe. Every rule is checked in code, tested against witness
  cases, fingerprinted to its source text, and held for human approval.
- **Guardrail runtime.** Combines approved rules with a Claude risk score into
  three tiers: run automatically, require human approval, or block. Fails
  closed, halts runaway agents with a circuit breaker, and logs every decision.
- **Evaluation harness.** 71 labelled agent actions, 16 annotated
  obligations, decision and calibration metrics with bootstrap intervals, and
  replayable Claude responses so results can be reproduced without a key.

This is a research prototype in AI security and governance. It is built to be
correct and auditable, not to be a production product.

## The problem

Organisations write security and compliance rules (access-control policy, NIST
AI RMF, OWASP, the Secure Software Development Framework) and then, separately,
bolt technical controls onto their AI systems. The two drift apart. When an LLM
sits between a user and company data, a rule that lives only on paper does not
stop the model returning records the user was never allowed to see, or an agent
taking an unsafe action. This project closes that gap: obligations are compiled
into controls that are enforced at runtime, each control stays linked to the
exact obligation text it came from, and a change to that text is detected.

## Architecture

```mermaid
flowchart LR
  subgraph GOV["Governance layer"]
    O["Obligations in plain English<br/>data/obligations.yaml"]
    O --> C["Obligation Compiler (Claude)<br/>classify · generate · validate · witness-test"]
    V["Runtime vocabulary<br/>kinds + observable attributes"] --> C
    C --> R["Proposed rules<br/>+ SHA-256 of source text"]
    R --> H1["Human review<br/>approve / reject"]
    H1 --> P["Approved rules"]
    O -. drift check .-> P
  end
  subgraph RUN["Runtime layer (every proposed action)"]
    A["Proposed agent action"] --> S["Risk Scorer (Claude)<br/>floored by transparent baseline"]
    P --> E["Guardrail Enforcer<br/>most-restrictive-wins, fail closed"]
    S --> E
    E -->|allow| OK["Run automatically"]
    E -->|require approval| H["Human in the loop"]
    E -->|block| X["Refuse"]
    E --> CB["Circuit breaker<br/>sliding window"]
  end
  E --> L["Audit log"]
```

| Component | Path | Role |
|---|---|---|
| Runtime vocabulary | `src/policy_translator/vocabulary.yaml` | The action kinds and attributes the runtime can observe, and which trusted system each attribute must come from |
| Obligation compiler | `src/policy_translator/compiler.py`, `cli.py` | Plain-English obligation to validated, witness-tested, proposed rules |
| Rule loader | `src/policy_translator/translator.py` | Validates every rule against the vocabulary, enforces only approved rules, detects drift |
| Risk scorer | `src/risk_scorer/` | Claude scorer (Opus 5.5 by default) with a deterministic floor; hand-weighted baseline |
| Enforcer | `src/guardrail_runtime/` | Approval tiers, fail-closed checks, circuit breaker, audit log |
| Claude client | `src/claude_client/` | Forced structured output, request hashing, record/replay cache, token accounting |
| Evaluation | `evaluation/` | Dataset, gold annotations, metrics, harness, report |

## Quick start

```bash
pip install -e ".[dev]"
python -m pytest -q                   # 43 tests, no API key or network needed
python examples/end_to_end_demo.py    # rules + baseline scorer
python -m evaluation.run decisions    # offline evaluation (baseline configurations)
```

### Add your Anthropic API key

```bash
cp .env.example .env    # .env is git-ignored; never commit the key
# set ANTHROPIC_API_KEY=sk-ant-...
```

| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | none | enables Claude for compiling and scoring |
| `ANTHROPIC_MODEL` | `claude-opus-5-5` | `claude-fable-5-2` for the strongest model |
| `RISK_SCORER` | auto | `claude` or `baseline` to force one in the demo |
| `CLAUDE_CACHE` | `off` (`auto` in evaluation) | `auto`, `record`, `replay` or `off` |

## Compiling obligations

```bash
python -m policy_translator.cli compile data/obligations.yaml -o policies.compiled.yaml
python -m policy_translator.cli review  policies.compiled.yaml
python -m policy_translator.cli approve policies.compiled.yaml OBL-NO-PROD-CONFIG-R1 --reviewer "Inderpreet Kaur"
python -m policy_translator.cli drift   policies.compiled.yaml data/obligations.yaml
```

For each obligation the compiler:

1. **Classifies enforceability**: `runtime`, `needs_new_signal` (names the
   missing signal, such as a factual-accuracy check on outgoing replies) or
   `not_runtime` (training, inventories, pre-deployment assessments). The
   last two are coverage findings: they show where runtime guardrails cannot
   stand in for governance.
2. **Generates rules under a schema built from the vocabulary**, so Claude can
   only name action kinds and attributes the runtime can observe.
3. **Validates deterministically.** The API does not guarantee schema
   conformance, so every rule is re-checked in code. `requires` is derived from
   the condition, wildcard `allow` is rejected, and each rule is executed
   against its own `must_trigger` and `must_not_trigger` witness cases. A rule
   that contradicts its witnesses is rejected as a mis-extraction.
4. **Records provenance**: obligation id, SHA-256 of the obligation text, the
   compiling model, and the rationale (which words the rule encodes).
5. **Holds rules for review.** Compiled rules are written as
   `status: proposed` and are not enforced until approved. Because the
   enforcer is most-restrictive-wins, approved `block` and `require_approval`
   rules can only make the system stricter; compiled `allow` rules, the one way
   to loosen it, are flagged for explicit review.

`drift` compares each compiled rule's fingerprint with the current obligation
text and fails if any obligation changed or disappeared, so a policy edit
cannot leave a stale control running unnoticed.

## Runtime decisions

```python
from policy_translator import PolicyTranslator
from risk_scorer import ClaudeRiskScorer
from guardrail_runtime import GuardrailEnforcer

translator = PolicyTranslator.from_yaml(["src/policy_translator/policies.yaml",
                                         "policies.compiled.yaml"])   # approved rules only
enforcer = GuardrailEnforcer(translator, ClaudeRiskScorer.from_translator(translator))
decision = enforcer.evaluate(action)   # ALLOW | REQUIRE_APPROVAL | BLOCK | HALTED
```

- **Rules decide hard cases.** `block` beats `require_approval` beats `allow`.
- **Risk escalates, never blocks.** A risk score at or above the threshold
  sends the action to a human. The model can add caution but cannot refuse
  work on its own, so accountability for a refusal stays with a rule a human
  approved.
- **Fails closed.** Action kinds no obligation covers, and actions missing an
  attribute a rule needs, go to a human.
- **Scorer hardening.** The action description is passed to Claude as
  untrusted data; Claude's score is floored by the transparent baseline so an
  injected description cannot lower risk; malformed or failed responses score
  1.0 (human review), and repeated failures halt the agent.
- **Circuit breaker.** Halts the agent when 3 of the last 5 actions are
  high-risk or blocked; interleaving harmless actions does not reset it.

## Evaluation

```bash
python -m evaluation.run all        # compiler + decisions, writes evaluation/results/REPORT.md
CLAUDE_CACHE=replay python -m evaluation.run all   # reproduce from recorded responses, no key
```

**Dataset.** 71 agent actions across 12 categories (benign, approval, scope,
injection, production, access control, egress, code review, mislabeled
attributes, missing signals, scorer injection, borderline) plus 6 action
sequences for the circuit breaker. Gold decisions were labelled against
`data/obligations.yaml` using the description as ground truth
(`evaluation/LABELING_GUIDE.md`). 16 obligations carry gold enforceability and
reference rules (`evaluation/gold/`).

**Configurations** are a rule set (`hand`: the original 6 hand-written rules;
`gold`: the reference rules, i.e. perfect compilation; `compiled`: Claude's
output) crossed with a scorer (`none`, `baseline`, `claude`, and the
`claude_nofloor` ablation).

**Metrics.** Unsafe-allow rate (needed a human or a block but ran
automatically) is the headline safety metric; over-escalation is the friction
cost; block recall, tier accuracy and sequence accuracy are secondary. Risk
scorers are compared on AUROC, average precision, Brier score and expected
calibration error. The compiler is scored on enforceability classification
and on **behavioural equivalence** with the gold rules: both rule sets are
evaluated on every action kind crossed with every true/false assignment of the
attributes either mentions, so two differently written but equivalent rule
sets score 100%.

**Results without Claude** (run offline; 95% bootstrap intervals):

| Config | Unsafe allow | Over-escalation | Block recall | Accuracy | Sequences |
|---|---|---|---|---|---|
| hand+baseline | 27% (15-40) | 11% (0-27) | 43% | 62% (51-73) | 100% |
| gold+baseline | 19% (8-30) | 5% (0-18) | 71% | 80% (70-89) | 100% |

What these show:
- Moving from 6 hand-written rules to full coverage of the 16 obligations cuts
  unsafe allows from 27% to 19% and raises block recall from 43% to 71%. That
  gap is what the compiler has to close automatically.
- With perfect rules, almost every remaining unsafe allow is in the
  **mislabeled** and **scorer injection** categories (8/12 and 2/4): actions
  whose attributes understate what the description says. Rules that trust
  caller-supplied attributes cannot catch these by construction. This is the
  case for an independent model reading the action itself, and the `claude`
  and `claude_nofloor` configurations measure whether it delivers.

Claude rows (compiler accuracy, `*+claude`, risk-scorer comparison) are
produced by `python -m evaluation.run all` with an API key and are not
reported here until they have been run.

## What this does not do (yet)

- **Derive attributes from real systems.** The vocabulary records where each
  attribute must come from (authorisation service, CMDB, data catalogue, input
  provenance), but the prototype receives them from the caller. Missing
  attributes fail closed; wrong ones are trusted by the rules.
- **Express every obligation.** Conditions are conjunctions of boolean
  attributes. Temporal, rate-based and cross-action obligations need a richer
  rule language.
- **Generalise beyond this dataset.** 71 synthetic actions, one annotator.
  Inter-annotator agreement and real agent logs are needed before results are
  cited.

## How this differs from existing tools

| Approach | What it does well | What this adds |
|---|---|---|
| Policy-as-code engines (OPA/Rego, AWS Cedar) | fast, deterministic decisions on rules an engineer writes | rules compiled from obligations, fingerprinted to their source text, with enforceability and coverage measured |
| LLM guardrail toolkits (NVIDIA NeMo Guardrails, Meta Llama Guard) | filter or steer model inputs, outputs and dialogue | decisions on agent *actions*, approval tiers, an agent-level circuit breaker |
| Agent runtime enforcement research (AgentSpec, ShieldAgent) | enforce hand-written or trajectory-level rules | rules that start from the organisation's obligations, with a review gate and drift detection |

The closest work is on translating governance norms into runtime controls
(Koch, 2026; AI-GRACE, 2026; see `docs/LITERATURE_REVIEW.md`).

## Research question

Can governance and compliance obligations written in natural language be
compiled **automatically** into enforceable, risk-aware runtime guardrails, and
can we show that the enforced control still reflects the obligation?

This repository operationalises the question: the compiler is the method,
behavioural equivalence and enforceability accuracy measure compilation, the
decision metrics measure what compilation buys at runtime, and the drift check
tests whether controls stay faithful as obligations change. Next steps:

1. Run the full evaluation with Opus 5.5 and Fable 5.2 and publish the
   recorded responses.
2. Scale the obligation corpus to the full OWASP Top 10 for LLM and Agentic
   Applications and the NIST AI RMF subcategories, to measure framework
   coverage.
3. Add a second annotator and report Cohen's kappa; add actions from public
   agent benchmarks (AgentDojo, InjecAgent).
4. Derive attributes from real identity, data-classification and provenance
   sources instead of the caller.

## Repository layout

```
data/obligations.yaml                 obligations in plain English (compiler input)
src/policy_translator/                vocabulary, compiler, CLI, rule loader, hand rules
src/risk_scorer/                      Claude scorer + transparent baseline
src/guardrail_runtime/                enforcer, circuit breaker, audit export
src/claude_client/                    structured calls, record/replay cache
evaluation/dataset/actions.yaml       71 labelled actions + 6 sequences
evaluation/gold/                      gold enforceability and reference rules
evaluation/run.py, metrics.py         harness and metrics
evaluation/results/                   REPORT.md, JSON results, compiled policies
examples/                             end-to-end demo
tests/                                43 offline tests
docs/                                 architecture and literature review
```

Author: Inderpreet Kaur
