# Improvement inventory

This file maps each item in [improvement-list-2026-12-19.txt](improvement-list-2026-12-19.txt) and in the proposed hybrid architecture draft (not committed) to code. The draft was supplied in the session as a proposal. Statuses:

- **Main**: on `origin/main` at `2284c6f`.
- **Branch**: added on `claude/gallant-cray-dwq82z` and not merged.
- **Partial**: some of the item is implemented in code; the rest needs work.
- **External**: needs a target environment, real workloads, people or an independent party.

Stage numbers refer to the order of work on the branch:

1. Boundary
2. Evaluation and runtime
3. Advisory and interpretability
4. Outbox and evidence
5. Tests and gates
6. Pilot and market

Each row's final status is in the [status page](status/index.html).

## Improvement note

| ID | Item | Mapped to | Stage |
| --- | --- | --- | --- |
| N1 | Gateway as the only authorized tool caller, with agent credentials removed; test direct-call denial, exact-byte binding and replay; reconcile crashes between dispatch and outbox | `src/gateway.js`, `src/runtime.js`, `test/gateway*.test.js`. Branch adds intent-before-dispatch, uncertain holds, gateway-principal binding and payload rules. Network exclusivity is External. | 1, 4 |
| N2 | Federation and workload identity, scoped roles, rotation, TLS, ingress, workspace isolation, beyond single-instance SQLite | `src/identity.js`. Branch adds named-only mode, reload, and advisor and researcher roles. Federation, TLS, ingress, tenancy and HA are External. | 1 |
| N3 | Service objectives; concurrency, outage, restart and backup/restore tests; idempotency, degraded mode and recovery targets | Existing restart, outbox and recovery tests. Branch adds a multi-process claim race, restore-and-restart, local latency smoke and a degraded-mode doc. SLO/RTO/RPO values are External. | 4, 5 |
| N4 | External journal anchoring; independent export verification; incident and approval routing with owners and timeouts; intent-to-outcome provenance; recovery evidence | `src/evidence.js`, `src/recovery.js`. Branch adds a checkpoint endpoint, an anchor register, the provenance explanation and response acknowledgements. Enterprise routing is External. | 4 |
| N5 | Real-workload pilot; adapters, simulation, budgets, shadow replay; rollout gated on measured outcomes | Simulation and budgets exist. Branch adds evidence-gate definitions. Pilot, adapters and shadow replay are External or remaining. | 5, 6 |
| H1 | Hybrid: agents assess, a versioned policy decides on a frozen snapshot, hard gates cannot be overridden, uncertainty goes to denial or human review | Branch: `src/advisory.js`, check order in `src/safety.js` | 3 |
| H2 | Test judges independently; monitor correlated failures; record versions and outcomes | Branch: assessor families, miss tracking. Independent judge evaluation is External. | 3 |
| H3 | Same boundary for enterprises and labs, with per-use-case policies | Branch: assurance profiles. Lab profile presets are documented. | 1, 2 |

## Release-readiness review

| ID | Item | Mapped to | Stage |
| --- | --- | --- | --- |
| R1 | Real tool boundary per integration; target-specific payload semantics | Branch: gateway `payloadRules`. Per-integration isolation is External. | 1 |
| R2 | Legacy keys without expiry or allowlist; startup-only load; least privilege, rotation, revocation, reviewer identity, separation of duties, TLS | Branch: named-only mode, reload, two-person approval quorum, approver attribution. TLS is External. | 1 |
| R3 | Backup/restore, reconciliation, isolation, concurrency, load, RTO/RPO, external anchoring, independent security assessment | Branch: restore test, multi-process race, anchors, latency smoke. RTO/RPO targets and the assessment are External. | 4, 5 |
| R4 | Describe the release as a bounded pilot | Docs and status page | 6 |
| R5 | Attestation opt-in: an unenrolled deployment accepts unsigned validation | Branch: profile `signedValidation: required` fails closed | 2 |
| R6 | Full service and gateway recovery, off-site backups, measured RTO/RPO | Branch: local restore-and-restart test. Off-site backups and measurement are External. | 4 |
| R7 | Multi-process and load admission; real connector; human identity separation | Branch: multi-process race, quorum. Real connector is External. | 1, 5 |

## Holistic plan and safety-lab improvements

| ID | Item | Mapped to | Stage |
| --- | --- | --- | --- |
| P0 | Gateway-only egress, scoped identity, exact-action approvals, one-use claims, bypass and replay tests | As N1, R2 | 1 |
| P1 | Reconcile outcomes, anchor evidence, test recovery and review, explain decisions, link traces, pilots, ROI and pricing | Stage 4. ROI and pricing are External. | 4, 6 |
| L1 | Evaluation plane: versioned models, datasets, tests and thresholds, bound to the deployment | Branch: evaluation evidence with suite, dataset and artifact digests | 2 |
| L2 | Runtime: isolate experiments, flag risk, test stop and rollback | Branch: runtime monitor and response acknowledgements. Real stop and rollback are External. | 2 |
| L3 | Interpretability plane: hooks, versioned methods, fidelity tests | Branch: `src/interpretability.js` research register (no model hooks) | 3 |
| L4 | Selectable modes with coverage | Branch: assurance profiles | 1 |
| L5 | Agreed thresholds, held-out failure rates, response time, independent review | Branch: thresholds in evaluation evidence, response-time metrics. Agreeing the thresholds is External. | 2, 5 |

## Draft architecture

| ID | Item | Mapped to | Stage |
| --- | --- | --- | --- |
| D1 | Hybrid flow: adapter, admission, swarm, human, verifier, claim, gateway, outbox, journal, external checkpoint, evaluation, monitor, interpretability | Rows above | 1–4 |
| D2 | Signed evaluation results with thresholds, uncertainty, artifacts and expiry; re-evaluation on change; hold on stale evidence | Branch: v2 signing, artifact digest, freshness through policy lifetime | 2 |
| D3 | Response: pause claims, contain or stop, revoke, roll back; record and exercise | Branch: incident hold, response requests and acknowledgements, drills | 2 |
| D4 | Interpretability: scoped hooks, versioned experiments, protections, interventions and controls, provenance, findings only advise | Branch: research register, verifier review, no admission effect | 3 |
| D5 | Selectable modes with versions, effective time, coverage and gaps | Branch: assurance profiles | 1 |
| D6 | Identity, policy version, digest, expiry and one-use claim bindings; gateway mediation; outbox; idempotency; ambiguous outcomes investigated; anchored evidence | Main plus branch principal binding, uncertain holds, anchors | 1, 4 |
| D7 | Evidence gates: bypass, replay and recovery, failure and load, adversarial evaluations, drills, interpretability baselines, residual risk | Branch: [evidence gates](evidence-gates.md) with local results. Target runs are External. | 5 |
