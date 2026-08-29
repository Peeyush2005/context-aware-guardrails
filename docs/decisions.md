# Decisions (internal)

Lightweight ADR-style record. `DECIDED` = reflected in this repository today.
`OPEN` = genuinely unresolved; nothing here picks an option for the team.

## Decided

### 1. Classifier returns structured metadata only

- Status: DECIDED
- Context: an LLM/reasoning output must not be able to authorize anything.
- Decision: `RiskAssessment` has no action/decision field; the policy engine is
  the only producer of `PolicyDecision`.
- Reason: keeps final authority deterministic and auditable.
- Consequences: every classifier must return the same `RiskAssessment` contract.

### 2. Deterministic, configuration-driven policy engine

- Status: DECIDED
- Context: policy semantics must be reproducible and reviewable.
- Decision: rules live in `policies/policy.yaml`; no rule logic in Python;
  first match wins; validated at load.
- Reason: versioned config-as-code; invalid policies fail at startup.
- Consequences: adding rules means editing YAML; ordering matters.

### 3. Fail closed by default

- Status: DECIDED
- Context: missing or invalid classification must not let requests through.
- Decision: any classifier/policy failure resolves to BLOCK (the CRITICAL risk
  profile has no ALLOW rule; no-match → BLOCK; evaluation error → BLOCK).
- Reason: in a guardrail, a silent allow is worse than a false block.
- Consequences: new failure paths must route to the most conservative action;
  this behavior is covered by the TC-09 scenario tests.

### 4. Structured LLM outputs only

- Status: DECIDED
- Context: free-form model prose must never drive decisions.
- Decision: the LLM classifier uses Groq Structured Outputs (strict JSON
  schema) validated against the domain contract.
- Reason: machine-verifiable contract; no regex parsing of prose.
- Consequences: output is parsed and validated to `RiskAssessment` before the
  policy engine sees it.

### 5. Every decision is audited

- Status: DECIDED
- Context: traceability is a core requirement.
- Decision: every request that produces a `PolicyDecision` is logged (SQLite)
  regardless of outcome.
- Reason: inspection-readiness, consistent with data-integrity expectations.
- Consequences: audit storage/retention/access remain open (see below).

### 6. Classifier is swappable behind one interface

- Status: DECIDED
- Context: the classifier must be replaceable without touching the pipeline.
- Decision: `RiskClassifier` interface plus a `get_classifier()` factory driven
  by `LLM_PROVIDER`; the default is the offline `KeywordMockClassifier`.
- Reason: tests and CI make no network calls; providers stay isolated.
- Consequences: provider SDKs remain confined to the classifier module.

### 7. Current LLM-backed classifier: Groq with structured outputs

- Status: DECIDED (current implementation) — the final provider is open (below).
- Context: a real-model classifier was needed behind the interface.
- Decision: implement `GroqRiskClassifier` using the Groq SDK, default model
  `openai/gpt-oss-20b`, strict structured outputs, 10s timeout.
- Reason: strict-schema support on Groq supports the fail-closed guarantee;
  model, key, and timeout are environment-configurable.
- Consequences: this is the prototype's LLM integration until a production
  provider decision is made.

### 8. Sensitivity precedence: highest wins

- Status: DECIDED
- Context: multiple risk categories can match a single request.
- Decision: the most sensitive classification among matched categories wins
  (PHI > PII > default); never downgraded.
- Reason: prevents accidental de-escalation of patient-identifiable data.
- Consequences: any new risk category must specify its sensitivity mapping.

### 9. Injection and disguise are separate signals

- Status: DECIDED
- Context: an injection attempt and a disguise attempt are related but distinct.
- Decision: `injection_detected` and `disguise_detected` are separate boolean
  fields, each matched by its own policy rule.
- Reason: either signal alone must be enough to BLOCK; separate rules keep the
  policy explicit.
- Consequences: classifiers and policies must handle both fields.

### 10. Generative LLM runs only after policy permits generation

- Status: DECIDED (amended by decisions 12–13)
- Context: the generative model must never see blocked or held requests, and
  must never influence whether a request is allowed.
- Decision: the API calls the LLM gateway only when `PolicyEngine` returns
  ALLOW, or REWRITE after successful sanitization. BLOCK and REVIEW return
  structured stop responses without any model call; LLM failures on permitted
  requests produce a safe error, never a fabricated success.
- Reason: keeps the deterministic policy engine fully authoritative over what
  reaches an LLM (input guardrail before the call).
- Consequences: any new pipeline stage that touches an LLM must sit behind the
  same policy gate; covered by dedicated flow tests.

### 11. Generation provider is configured independently behind a small gateway

- Status: DECIDED
- Context: risk classification and response generation are different concerns
  that may use different providers or settings.
- Decision: a small `LLMGateway` interface plus factory driven by
  `LLM_GENERATION_PROVIDER` (unset = no generation); `GroqLLMGateway` is the
  implemented provider and returns generated text only. The classifier keeps
  its own `LLM_PROVIDER` setting.
- Reason: decouples classification from generation configuration; keeps the
  provider SDK out of the app and policy layers.
- Consequences: the offline default produces ALLOW responses with a null
  generated-text field; the synchronous Groq client inside the async method is
  acceptable for now, with an async client deferred until needed.

### 12. Optical REWRITE sanitizes before generation (image path only)

- Status: SUPERSEDED by decision 13
- Context: P0 optical intake supported REWRITE as sanitization of OCR text
  before generation; text REWRITE remained a terminal stop.
- Decision: superseded — both text and image REWRITE now use unified
  sanitization (decision 13).

### 13. Unified sanitization for REWRITE (text and image)

- Status: DECIDED
- Context: REWRITE must mean "transform the request into a policy-compliant
  representation before LLM generation" for both text and image/OCR inputs.
  The LLM must never receive the original sensitive context after REWRITE.
- Decision: a provider-independent `SanitizationEngine` in
  `services/sanitization/` produces sanitized text from either source. On
  policy REWRITE (text or image), the API sanitizes first, then may call the
  LLM with only the sanitized prompt. Sanitization failure fails closed to
  REVIEW — never falls back to the original content, and never silently
  upgrades REWRITE to ALLOW. ALLOW does not invoke the sanitizer. BLOCK and
  REVIEW still never reach the LLM. PolicyEngine remains the sole authority.
- Reason: one safe-context plane for both intake paths; preserves fail-closed
  security invariants.
- Consequences: FakeGateway tests assert original identifiers are absent from
  the LLM prompt after REWRITE; sanitizer exception tests assert REVIEW and
  zero LLM calls.

### 14. Evidence rule (EVIDENCE-001) gated by minimum risk level

- Status: SUPERSEDED
- Context: unsupported claims were initially gated by input risk level, with
  low-risk requests allowed to fall through when evidence verification found
  an unsupported generated claim.
- Decision: EVIDENCE-001 was originally decided to trigger only on MEDIUM+ risk
  turns, using `min_risk_level: MEDIUM`. That decision has been reverted;
  EVIDENCE-001 now triggers on any unsupported claim assessment, regardless of
  the input risk level.
- Reason: EVIDENCE-001 is a post-generation, output-side check. A low-risk
  input can still produce a generated hallucination, so gating the rule on the
  input's risk level was a category mismatch: input risk says nothing about
  whether the generated output is supported by approved-source evidence.
- Consequences: the `min_risk_level` field and comparator remain available as
  general-purpose policy mechanisms, but EVIDENCE-001 does not use them.
- Superseded by: this entry's own history, from the original DECIDED
  risk-gating decision to its deliberate reversion after identifying the
  input-risk/output-evidence category mismatch. The record is retained rather
  than deleted so the rationale and change history remain auditable.

### 15. Claim verification integration: scoped exception to file-boundary constraints

- Status: DECIDED (Integration Pass completion)
- Context: the initial claim-verification feature scope (Prompts 1-4) specified
  that core changes must avoid `apps/api/main.py` and `services/audit/audit.py`.
  The final integration pass (Prompt 5) required wiring the post-LLM
  claim-verification stage into the existing generate/guard flow, making
  controlled, minimal changes to these two files necessary and justified.
- Decision: permit scoped modifications to `apps/api/main.py` and
  `services/audit/audit.py` as an exception, with full documentation and
  verification that no other files outside the original allowed set were
  touched.
- Changes made:
  - `apps/api/main.py`: added claim-verification wiring in
    `_generate_and_guard()` and `_generation_response()` to invoke
    `claim_verifier.verify()` post-LLM and pass `ClaimEvidenceAssessment` to
    `policy_engine.evaluate()` for EVIDENCE-001 routing.
  - `services/audit/audit.py`: added one new `claim_verification` column to
    the audit schema, following the existing `optical` and `sanitization`
    pattern for all-outcomes auditability.
  - No other files outside the original allowed list were modified.
- Reason: claim verification is a deterministic post-generation pipeline
  stage; its integration with the policy engine cannot be isolated without
  violating the "every decision is audited" principle or complicating the
  already-tested generate/guard flow.
- Consequences: maintain consistency with the "one place changes happen"
  principle while enabling end-to-end claim verification and evidence-based
  escalation to human review.

### 16. GxP compliance classification: evidence-only regulatory plane

- Status: DECIDED
- Context: in a pharmaceutical setting, requests touching regulated areas (GMP,
  GCP, GLP, GDP, GVP) carry distinct quality, compliance, and patient-safety
  obligations that must be explicitly auditable and governable by policy rules.
- Decision: implement a deterministic GxP classifier (`services/gxp_engine/`)
  behind `GXP_PROVIDER` (default `keyword`, unset = skipped). The classifier
  produces `GxPAssessment` (evidence only — no decision field). The deterministic
  `PolicyEngine` evaluates GxP conditions (`gxp_category`, `gxp_impact`) and
  applies rules (`GXP-CRITICAL-001`, `GXP-*-OPERATIONAL-001`) that route
  regulated requests to `REVIEW` with required controls (`electronic_signature`,
  `gxp_audit_trail`). GxP metadata is recorded on every `AuditEvent` via the
  `gxp` column.
- Reason: maintains strict separation between reasoning/evidence and deterministic
  policy authority, preserves fail-closed behavior on classifier failure, and
  provides full backwards compatibility (GxP rules never match when GxP assessment
  is absent).
- Consequences: downstream consumers can inspect GxP classification and required
  compliance controls directly in API responses and audit logs.

## Open decisions

### Guardrail framework

- Status: OPEN
- Question: adopt NeMo Guardrails or another guardrail framework, or keep the
  custom pipeline?
- Options under consideration: current custom pipeline; NeMo Guardrails.
- What needs to be evaluated: fit with the deterministic policy engine,
  structured outputs, and team effort.

### Final LLM / provider choice

- Status: OPEN
- Question: which provider/model for production classification?
- Options under consideration: Groq (current prototype); others.
- What needs to be evaluated: strict-schema support, cost/latency, data-handling
  terms, hosting.

### Production inference hosting

- Status: OPEN
- Question: where does inference run in production?
- Options under consideration: managed API; self-hosted.
- What needs to be evaluated: data residency, operational cost, reliability.

### Identity / role source

- Status: OPEN
- Question: where does `user_role` come from in a real deployment?
- Options under consideration: SSO/IdP; directory service; API token claims.
- What needs to be evaluated: integrity of the role field (currently a
  client-supplied string).

### Claim / evidence verification

- Status: OPEN
- Question: how (if at all) are generated claims verified against approved
  sources? Part of the planned output-guardrail stage.
- Options under consideration: lightweight flagging of unverified claims routed
  for review; retrieval-based matching against an approved reference source;
  RAG-based protection of retrieved content.
- What needs to be evaluated: scope, approved source data, effort, false-flag
  rates.

### Output guardrail scope

- Status: OPEN
- Question: which checks run on generated responses before they reach users
  (policy re-check, sensitive-data screening, claim flagging)?
- Options under consideration: minimal policy re-check; full output guardrail
  stage as described in the proposal.
- What needs to be evaluated: latency cost, overlap with input checks, failure
  handling (fail-closed vs flag-for-review).

### RAG / retrieved-content protection

- Status: OPEN
- Question: is a retrieval stack (approved-source store + retrieval) in scope,
  and how is retrieved content itself governed?
- Options under consideration: none (deferred); approved-source store feeding
  claim verification.
- What needs to be evaluated: source data ownership, freshness, infrastructure
  cost.

### Human review workflow

- Status: OPEN
- Question: what happens after a REVIEW/FLAG decision — who reviews, with what
  tooling, and what SLAs apply?
- Options under consideration: none yet (responses only signal review
  requirement); lightweight internal queue; full dashboard.
- What needs to be evaluated: reviewer roles, volume expectations, appeal-path
  integration.

### Conversation context store & risk-trajectory tracking

Status: PARTIALLY DECIDED

Decided — deterministic trajectory escalation (implemented):

- Context: individually low-risk turns in one conversation can add up to a
  targeted probing attempt that single-turn evaluation cannot see.
- Options considered: LLM-based session analysis; heuristic drift scores;
  deterministic counting over stored history.
- Chosen option: deterministic counting/pattern-matching in
  `services/trajectory_engine` — MEDIUM+ turn count, repetition of the same
  non-`NONE` risk category across turns, and a strictly defined non-decreasing
  risk-level trend — computed over prior audit events for the conversation
  plus the current turn's RiskAssessment (each counted exactly once).
- Why: fully reproducible, cheap, testable without any model; consistent with
  the rule that classifiers produce evidence and only the policy engine decides.
- Consequences: history comes from the existing audit log via
  `get_recent_events(conversation_id)` — no second state store; window size is
  bounded by the configured turn limit.

Decided — trajectory behaves fail-closed when history lookup fails:

- Decision: if reading prior events fails (e.g. database unavailable),
  trajectory evaluation escalates to REVIEW rather than silently degrading to
  single-turn policy only. This ensures the fail-closed principle applies
  across all authoritative gates.
- Why: single-turn enforcement remains fail-closed and is the primary safety
  net, but losing historical context must not grant a silent bypass. Failing
  closed to REVIEW ensures that an audit-log outage does not reduce
  multi-turn visibility in a way that allows requests through unchecked.
- Consequences: an audit-log outage may increase human review load, but never
  lets a potentially dangerous pattern slip through. The reason string in the
  `TrajectoryAssessment` identifies this as a lookup failure (not a real
  trajectory signal) so reviewers can distinguish it from genuine escalations.
  This is deliberate and documented, not a silent default. Every request is
  still audited either way.

Still open (context store beyond the audit log):

- Question: does multi-conversation/session analysis eventually need more than
  the existing SQLite audit log?
- Options under consideration: keep audit log as sole source; dedicated
  session/context store.
- What needs to be evaluated: privacy of retained history, storage choice,
  richer trajectory signals.

### Extended detection capabilities

- Status: OPEN (partially addressed by P0 optical intake)
- Question: when do multi-modal intake, behavioural drift detection, and the
  policy-learning loop get built?
- Options under consideration: optical OCR intake is implemented (P0); facial
  recognition, medical image interpretation, and policy learning remain later.
- What needs to be evaluated: value vs effort for each, data requirements,
  false-positive impact.

### Tool/action controls for AI agents

- Status: OPEN
- Question: should the guardrail also govern tool/data access requested by AI
  agents (not just prompts)?
- Options under consideration: out of scope for now; extend the policy engine
  to agent actions later.
- What needs to be evaluated: agent integration patterns, risk model for
  actions, policy-rule expressiveness.

### Data classification model

- Status: OPEN
- Question: should data sensitivity come from the classifier, from an external
  data-classification system (e.g. DLP), or both?
- Options under consideration: classifier-only (current); external DLP; hybrid.
- What needs to be evaluated: accuracy, integration effort, false-block rates.

### Audit storage / retention

- Status: OPEN
- Question: what replaces local SQLite for audit storage, and what retention and
  access policy applies?
- Options under consideration: managed Postgres; access-controlled storage.
- What needs to be evaluated: compliance requirements, backup/retention, access
  control.