# Literature review: governance, ML, automation and guardrails for systemic risk

> A working map of the literature behind this project. Recent preprints
> (2025-2026) are listed as found and are still being read and verified.

## 1. How LLMs break application security assumptions

Conventional access control assumes deterministic code decides what a user can
see or do. An LLM between the user and the data changes that path. Indirect
prompt injection was shown to compromise real LLM-integrated applications by
hiding instructions in content the model reads (Greshake et al., 2023), building
on direct prompt-injection techniques (Perez & Ribeiro, 2022; Liu et al., 2023).
OWASP now lists prompt injection, sensitive-information disclosure and excessive
agency among the top risks for LLM applications (OWASP LLM Top 10, 2025 and 2026
editions), and
NIST and MITRE give wider taxonomies of attacks on AI systems (NIST AI 100-2;
MITRE ATLAS).

**Gap this leaves:** most of this work measures attack success against the model
or a benchmark agent (AgentDojo, Debenedetti et al., 2024; InjecAgent, Zhan et
al., 2024), not the resulting application defect, broken authorization or data
exposure, which is what practitioners actually test and fix.

## 2. Runtime guardrails for LLM agents

A fast-growing body of work enforces safety on agent actions at runtime. One line
argues the execution path is the central object of governance and formalises
compliance policies as deterministic functions over agent identity, path,
proposed action and organisational state ("Runtime Governance for AI Agents:
Policies on Paths", 2026). Others provide customizable runtime enforcement
(AgentSpec, ICSE 2026), verify trajectories against policy-derived temporal rules
(ShieldAgent), assess each action in its trajectory context with a risk-aware
world model (DreamGuard), or add formal verification (LeanGuard; "type-checked
compliance" with Lean 4 theorem proving for agentic financial systems).
Architectural syntheses include the Swiss Cheese Model for AI safety (a taxonomy
and reference architecture for multi-layered guardrails) and toolkits such as
NVIDIA NeMo Guardrails and Meta's Llama Guard. A useful systematization is "SoK:
Mapping LLM Agent Guardrails Against Real-World Incidents" (2026).

**Gap this leaves:** guardrails are mostly tied to specific attacks or tools, not
derived from an organisation's governance obligations.

## 3. From governance to enforceable controls (the bridge, and the gap)

The newest and thinnest layer is the automatic translation of governance into
enforcement. Koch (2026) proposes a layered translation method for runtime
guardrails in agentic AI, "from governance norms to enforceable controls".
Operationalization frameworks map organizational objectives and obligations to
deployment controls (AI-GRACE, 2026; "AI Governance Control Stack for Operational
Stability", 2026), and "Governance-as-a-service" proposes a multi-agent framework
for compliance and policy enforcement (2025). OWASP's GenAI Security Industry
Framework Crosswalk (2026) maps GenAI risks to controls in 25 frameworks, but does
not ask whether a mapped control can be enforced at runtime or what evidence shows
it operates. That question is open, and it is the one this research targets.

## 4. Systemic risk, model risk and circuit breakers

On the enterprise and regulated side, model risk management is being reframed for
AI: continuous governance with dynamic guardrails, real-time monitoring and
human-in-the-loop oversight, moving from periodic validation to continuous
governance (Moody's, 2026), reinforced by revised supervisory guidance (OCC
Bulletin 2026-13). Operational guidance now calls for defining guardrails for
agent autonomy, including automated circuit breakers that halt agent operations
after a threshold, plus IAM, cost caps and observability as "governance FOR AI"
(Mandiant, 2026). Frontier-governance frameworks define systemic-risk categories
and automated controls that can pause or terminate a system (Future of Life
Institute AI Safety Index, 2026).

## 5. Standards this work builds on

NIST AI Risk Management Framework (AI 100-1) and its generative-AI profile (AI
600-1); OWASP Top 10 for LLM Applications (2025, and the 2026 edition) and for
Agentic Applications (2026); NIST Secure Software Development Framework (SP 800-218 and the generative
AI profile 800-218A); OWASP Application Security Verification Standard (ASVS 5.0);
MITRE ATLAS.

## The research gap, in one paragraph

Governance frameworks (NIST, OWASP, model-risk guidance) and technical guardrails
(AgentSpec, ShieldAgent, LeanGuard, DreamGuard) exist as two separate worlds.
Automatically translating governance and compliance obligations into enforceable,
risk-aware runtime guardrails that prevent systemic risk, and proving that the
enforced control still reflects the obligation, is still an open problem. That is
the problem this PhD addresses, and the prototype in this repository is a first
sketch of it.

## References (working)

Foundation (verified, established):
- OWASP Foundation. OWASP Top 10 for Large Language Model Applications, 2025.
- OWASP GenAI Security Project. Top 10 for LLM Applications 2026.
- OWASP GenAI Security Project. Top 10 for Agentic Applications for 2026 (Dec 2025).
- OWASP GenAI Security Project. GenAI Security Industry Framework Crosswalk (2026).
- Greshake, K., et al. (2023). Not what you've signed up for: compromising
  real-world LLM-integrated applications with indirect prompt injection. AISec '23.
- Liu, Y., et al. (2023). Prompt injection attack against LLM-integrated
  applications. arXiv:2306.05499.
- Perez, F., & Ribeiro, I. (2022). Ignore previous prompt. NeurIPS ML Safety WS.
- Debenedetti, E., et al. (2024). AgentDojo. NeurIPS 2024 Datasets & Benchmarks.
- Zhan, Q., et al. (2024). InjecAgent. Findings of ACL 2024.
- Vassilev, A., et al. (2024). Adversarial machine learning. NIST AI 100-2e2023.
- MITRE. ATLAS: Adversarial Threat Landscape for AI Systems.
- Deng, G., et al. (2024). PentestGPT. USENIX Security 2024.
- Li, Z., Dutta, S., & Naik, M. (2025). IRIS. ICLR 2025.
- NIST. Secure Software Development Framework, SP 800-218 and 800-218A.
- OWASP. Application Security Verification Standard (ASVS) 5.0.
- NIST. AI Risk Management Framework (AI RMF 1.0), NIST AI 100-1; profile AI 600-1.

Governance-to-guardrails and runtime safety (2025-2026 preprints and reports, verify before formal citation):
- "Runtime Governance for AI Agents: Policies on Paths" (2026).
- "SoK: Mapping LLM Agent Guardrails Against Real-World Incidents" (2026).
- Koch, C. (2026). From governance norms to enforceable controls: a layered
  translation method for runtime guardrails in agentic AI.
- AI-GRACE: a use-case operationalization framework for agentic AI (2026).
- "AI Governance Control Stack for Operational Stability" (2026).
- "Governance-as-a-service: a multi-agent framework for AI system compliance and
  policy enforcement" (2025).
- Wang, H., Poskitt, C., & Sun, J. AgentSpec: customizable runtime enforcement
  for safe and reliable LLM agents. ICSE 2026.
- ShieldAgent; DreamGuard; LeanGuard; "Swiss Cheese Model for AI Safety" (ICSA
  2025); NVIDIA NeMo Guardrails; Meta Llama Guard.
- Model Risk Management in the Age of AI (Moody's, 2026); OCC Bulletin 2026-13.
- Mandiant, AI Risk and Resilience 2026; Future of Life Institute AI Safety
  Index, Winter 2026.
