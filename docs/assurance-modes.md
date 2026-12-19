# Assurance modes, advisory review and decision explanations

Canary keeps one deterministic enforcement boundary. Selectable modes decide which extra checks run for each deployment. Agents, model judges and runtime monitors can supply advice and evidence. They can add a denial, an escalation or a hold. They can never turn a denial into an allow.

This page describes what is implemented on this branch. The [status map](#status-against-the-proposed-architecture) at the end compares it with the proposed hybrid architecture. Tests in `test/assurance-modes.test.js`, `test/runtime-monitor.test.js`, `test/evaluation-attestation.test.js`, `test/identity-rotation.test.js` and `test/gateway-reconciliation.test.js` exercise this behavior in a single process with synthetic data. These tests do not validate real workloads, judge quality or production load.

## Assurance profile

An operator publishes a versioned profile per registered deployment with `POST /api/assurance/profiles`. Unset fields keep their defaults. A deployment without a profile has version 0 and the defaults, which match the behavior before profiles were added.

| Mode | Values (default first) | Effect |
| --- | --- | --- |
| `approvals` | `per-control`, `all` | `all` requires an approval bound to the exact digest for every action in the deployment. Per-action controls still apply. |
| `semanticReview` | `off`, `advisory`, `required` | `advisory` records and explains advice. `required` blocks until enough independent advice exists and sends escalations to a human. |
| `minAssessors`, `minAssessorFamilies` | `1`, `1` | Distinct assessors, and distinct assessor families, required in `required` mode. Families guard against shared blind spots. |
| `escalateAt`, `minConfidence` | `high`, `0.6` | Advice at or above this risk, or below this confidence, escalates the attempt. A spread of two or more risk levels also escalates it. |
| `runtimeMonitor` | `record`, `hold` | `hold` turns high or critical runtime signals into a deployment incident. |
| `evaluationEvidence` | `optional`, `required` | `required` accepts a passing validation only with held-out evaluation metadata. |

Each publication increments the version and records `effective_at` in the journal. A gate records the profile version it used, so a later profile change denies the unclaimed attempt with `Assurance profile changed since the gate`. Canary refuses to relax a mode while the deployment has an active incident. The journal is always on. It cannot be disabled because every other evidence claim depends on it.

`GET /api/assurance/coverage?deployment=…` (operator, verifier or auditor) lists each boundary as `enforced`, `partial`, `observing`, `optional` or `disabled`. It also lists gaps, profile history, external assumptions and limitations. Canary cannot see network exclusivity or downstream credentials, so the report always lists them as assumptions. Enabling a mode does not protect actions admitted before `effective_at`.

## Advisory semantic review

An `advisor` credential calls `POST /api/advisories` with `id`, `deployment`, `actionDigest`, `assessor`, `assessorFamily`, `assessorVersion`, `risk` (`low`–`critical`), `confidence` (0–1), `rationale` and optional `evidence`. The `advisor` role cannot call gate, claim, outcome or export routes. Named advisor principals can be scoped to deployments. Each assessor gives one piece of advice per attempt. An identical retry returns the stored row. Advice with different content gets a 409, as does advice sent after a claim or outcome. Once a gate exists, advice must match its deployment and digest.

When the deployment requires semantic review, admission takes a frozen snapshot of the advice for the exact digest. The snapshot holds the advisory IDs and a hash of each assessor's identity, version, risk and confidence. Admission then applies a fixed rule. Too few assessors or families is a denial. An escalation needs an `approvals` record bound to the same digest, workflow, action and `approvalRef`, made after the latest advice. Late advice can still block a claim. It cannot unblock one.

`GET /api/advisories/performance` (operator or verifier) joins advice to reported outcomes. It counts per-assessor `missed_failures` (rated low or medium, then failed) and `shared_misses` (failed outcomes that every assessor rated below high). These are early signs of correlated judge failure. Evaluating the judges themselves remains an external task.

## Runtime safety monitor

Trusted adapters report `POST /api/monitor/signals` with the ingest role, using `id`, `deployment`, optional `eventId`, `kind` (`policy_violation`, `anomalous_output`, `resource_abuse`, `tool_error`, `data_exposure`, `other`), `severity` and `detail`. Retries are idempotent by `id`. In `hold` mode, a high or critical signal opens or joins the deployment incident. The incident blocks new gates and unclaimed attempts. Its evidence view (`GET /api/incidents/{id}/evidence`) includes the stored signal. Containment and independent resolution use the existing incident workflow. The trusted workflow must still stop or roll back work that was already dispatched.

## Evaluation evidence

A validation can carry an `evaluation` object with `suite`, `suiteVersion`, `datasetDigest`, `heldOut`, `metric`, `score`, `threshold`, optional `higherIsBetter` (default `true`) and optional `uncertainty` (default `0`). Canary rejects a verdict that disagrees with the pessimistic score (score minus uncertainty, or plus uncertainty when lower is better) compared with the threshold. If [signed validation](validation-attestation.md) applies, the signature also covers this metadata (`canary.validation.v2`). With `evaluationEvidence: required`, a pass without held-out metadata shows `evaluation_required` in readiness and blocks admission.

## Decision explanations

Every gate stores an explanation from the moment it was decided. It lists each check in order with `pass`, `fail` or `not_evaluated`, plus the policy, control and profile versions, validation status, and the advice snapshot. `GET /api/gates/{id}/explanation` (operator, verifier or auditor) returns the explanation together with the claim, any claim denials from the journal, and the reported outcome. Gates decided before this version have a null explanation. Workflows do not receive the explanation in gate responses. Policy simulation returns the same check trace for live and candidate configurations. These are audit traces of deterministic rules, not mechanistic interpretability of the model.

## Journal checkpoints

`GET /api/evidence/checkpoint` returns the latest `{ format, seq, hash }`. Store it outside the service, for example in a separate account or a transparency log. Later, pass it to the [offline verifier](evidence-verification.md) to anchor an export. Canary does not submit the checkpoint to any external system itself.

## Status against the proposed architecture

| Proposed element | Status on this branch |
| --- | --- |
| Trusted adapter freezes bytes and digest; atomic single-use claim | Existing; unchanged |
| Scoped identity, budgets, policy controls at admission | Existing. Added: `advisor` role, named-only mode, credential reload |
| Advisory swarm, human reviewer for escalations | Implemented as advice records and a deterministic escalation rule. No agents or judges ship with Canary. |
| Credential-holding gateway; durable outbox and reconciliation | Existing. Added: intent persisted before dispatch, uncertain outcomes held for reconciliation |
| Selectable audit, approval and controls with active coverage | Implemented for approvals, semantic review, runtime monitor and evaluation evidence. The journal stays always on. |
| Versioned models, datasets, tests; held-out gates | Partial: evaluation metadata, held-out requirement and signed thresholds. Canary does not run evaluations. |
| Runtime safety monitor; escalate, contain, stop, rollback | Partial: signals and incident holds. Stop and rollback remain workflow responsibilities. |
| External checkpoint and audit | Partial: checkpoint endpoint and offline verification. No built-in external anchoring service. |
| Interpretability hooks and experiments | Not implemented. Requires model access and a research workflow outside this service. |
| Evidence gates: bypass, load, recovery, response drills, pilots | Not demonstrated. These require target environments and real workloads. |

[Architecture](architecture.md) · [Identity](identity.md) · [Tool gateway](tool-gateway.md)
