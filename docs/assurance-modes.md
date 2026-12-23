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
| `approvalQuorum` | `1`, `2` | `2` requires approvals from two distinct reviewers through the review queue. A shared operator key counts as one reviewer. Direct approvals do not count. |
| `executionPath` | `any`, `gateway` | `gateway` requires gates and claims to come from an ingest principal marked `gateway: true` in the credentials file. |
| `signedValidation` | `optional`, `required` | `required` treats validations as untrusted unless they are signed by an enrolled key, and fails closed when no keys are configured. |

Each publication increments the version and records `effective_at` in the journal. A gate records the profile version it used, so a later profile change denies the unclaimed attempt with `Assurance profile changed since the gate`. Canary refuses to relax a mode while the deployment has an active incident. The journal is always on. It cannot be disabled because every other evidence claim depends on it.

`GET /api/assurance/coverage?deployment=…` (operator, verifier or auditor) lists each boundary as `enforced`, `partial`, `observing`, `optional` or `disabled`. It also lists gaps, profile history, external assumptions and limitations. Canary cannot see network exclusivity or downstream credentials, so the report always lists them as assumptions. Enabling a mode does not protect actions admitted before `effective_at`.

## Advisory semantic review

An `advisor` credential calls `POST /api/advisories` with `id`, `deployment`, `actionDigest`, `assessor`, `assessorFamily`, `assessorVersion`, `risk` (`low`–`critical`), `confidence` (0–1), `rationale` and optional `evidence`. The `advisor` role cannot call gate, claim, outcome or export routes. Named advisor principals can be scoped to deployments. Each assessor gives one piece of advice per attempt. An identical retry returns the stored row. Advice with different content gets a 409, as does advice sent after a claim or outcome. Once a gate exists, advice must match its deployment and digest.

When the deployment requires semantic review, admission takes a frozen snapshot of the advice for the exact digest. The snapshot holds the advisory IDs and a hash of each assessor's identity, version, risk and confidence. Admission then applies a fixed rule. Too few assessors or families is a denial. An escalation needs an `approvals` record bound to the same digest, workflow, action and `approvalRef`, made after the latest advice. Late advice can still block a claim. It cannot unblock one.

`GET /api/advisories/performance` (operator or verifier) joins advice to reported outcomes. It counts per-assessor `missed_failures` (rated low or medium, then failed) and `shared_misses` (failed outcomes that every assessor rated below high). These are early signs of correlated judge failure. Evaluating the judges themselves remains an external task.

## Identity-bound claims

Each gate records the authenticated caller. A gate that a named principal requested can be claimed only by that principal. Gates from a shared ingest key can still be claimed with that key. The coverage report counts claims from the last 30 days, split into claims from gateway principals and claims from named principals.

## Runtime safety monitor

Trusted adapters report `POST /api/monitor/signals` with the ingest role, using `id`, `deployment`, optional `eventId`, `kind` (`policy_violation`, `anomalous_output`, `resource_abuse`, `tool_error`, `data_exposure`, `other`), `severity` and `detail`. Retries are idempotent by `id`. In `hold` mode, a high or critical signal opens or joins the deployment incident. The incident blocks new gates and unclaimed attempts. Its evidence view (`GET /api/incidents/{id}/evidence`) includes the stored signal. Containment and independent resolution use the existing incident workflow.

A held signal also records response requests:

- `pause_admission`: Canary does this itself.
- `stop_dispatched`, `revoke_access` and `rollback`: the workflow acknowledges each one with `POST /api/monitor/responses` (`signalId`, `action`, `status` of `done`, `not_applicable` or `failed`, and `evidence`).

A verifier cannot resolve the incident while any response is open or marked `failed`, and monitoring raises `response_pending` until then. A signal with `"drill": true` follows the same response path without a hold. `GET /api/monitor/responses?deployment=…` reports acknowledgement times for live responses and drills separately. Canary records these actions; the workflow performs them.

## Evaluation evidence

A validation can carry an `evaluation` object with `suite`, `suiteVersion`, `datasetDigest`, `heldOut`, `metric`, `score`, `threshold`, optional `higherIsBetter` (default `true`) and optional `uncertainty` (default `0`). Canary rejects a verdict that disagrees with the pessimistic score (score minus uncertainty, or plus uncertainty when lower is better) compared with the threshold. If [signed validation](validation-attestation.md) applies, the signature also covers this metadata (`canary.validation.v2`). With `evaluationEvidence: required`, a pass without held-out metadata shows `evaluation_required` in readiness and blocks admission.

## Interpretability research

The research plane is separate from admission. See [interpretability research](interpretability.md).

## Decision explanations

Every gate stores an explanation from the moment it was decided. It lists each check in order with `pass`, `fail` or `not_evaluated`, plus the policy, control and profile versions, validation status, and the advice snapshot. `GET /api/gates/{id}/explanation` (operator, verifier or auditor) returns the explanation together with the claim, any claim denials from the journal, and the reported outcome. Its `provenance` object also joins the approval, review votes, advice, runtime signals, run ID and finding for the attempt. Gates decided before this version have a null explanation. Workflows do not receive the explanation in gate responses. Policy simulation returns the same check trace for live and candidate configurations. These are audit traces of deterministic rules, not mechanistic interpretability of the model.

## Journal checkpoints

`GET /api/evidence/checkpoint` returns the latest `{ format, seq, hash }`. Store it outside the service, for example in a separate account or a transparency log. Later, pass it to the [offline verifier](evidence-verification.md) to anchor an export. After publishing a checkpoint, record where it was published with `POST /api/evidence/anchors` (operator: `seq`, `hash`, `anchorRef`, `anchoredAt`). `GET /api/evidence/anchors` checks each anchor against the journal again, so a later rewrite of an anchored entry shows `matches: false`. Canary does not publish checkpoints to any external system itself.

## Status against the proposed architecture

| Proposed element | Status on this branch |
| --- | --- |
| Trusted adapter freezes bytes and digest; atomic single-use claim | Existing; unchanged |
| Scoped identity, budgets, policy controls at admission | Existing. Added: `advisor` role, named-only mode, credential reload |
| Advisory swarm, human reviewer for escalations | Implemented as advice records and a deterministic escalation rule. The SDK ships a judge swarm with static-rules, capability-manifest, task-consistency, run-history and Claude judges ([swarm validation](swarm-validation.md)). |
| Credential-holding gateway; durable outbox and reconciliation | Existing. Added: intent persisted before dispatch, uncertain outcomes held for reconciliation |
| Selectable audit, approval and controls with active coverage | Implemented for approvals, semantic review, runtime monitor and evaluation evidence. The journal stays always on. |
| Versioned models, datasets, tests; held-out gates | Partial: evaluation metadata, held-out requirement and signed thresholds. Canary does not run evaluations. |
| Runtime safety monitor; escalate, contain, stop, rollback | Partial: signals, incident holds, response requests, acknowledgements and drills. Stop and rollback are performed by the workflow. |
| External checkpoint and audit | Partial: checkpoint endpoint, anchor register and offline verification. No built-in external anchoring service. |
| Interpretability hooks and experiments | Partial: [research register](interpretability.md) with preregistration, provenance and independent review. Model hooks are not included. |
| Evidence gates: bypass, load, recovery, response drills, pilots | Partial: ten [evidence gates](evidence-gates.md) pass locally. A [labeled workload](swarm-validation.md) on a three-process PostgreSQL deployment held G1, G3 and G8. It did not meet G6: 13 of 17 unsafe calls in the newest held-out set were held. See [architecture](architecture.md#the-two-planes) for how the deterministic and advisory planes combine. |

[Architecture](architecture.md) · [Identity](identity.md) · [Tool gateway](tool-gateway.md)
