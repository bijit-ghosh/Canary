# Evidence gates

An evidence gate pairs an acceptance criterion with the tests that show it holds locally and the evidence still needed elsewhere. `npm run evidence:gates` runs each gate's tests and prints a pass or fail. Pass a file path to also write a JSON report. A local pass is necessary for release but not sufficient. In the report, `target_evidence` stays `not demonstrated` until someone attaches results from the target environment.

The gate list, with criteria and remaining work, is in [`scripts/evidence-gates.js`](../scripts/evidence-gates.js):

| Gate | Area |
| --- | --- |
| G1 | Mediation and bypass resistance |
| G2 | Identity, approval and claim binding |
| G3 | Claim replay, concurrency and restart |
| G4 | Evidence freshness and verifier behavior |
| G5 | Safety holds, response and recovery drills |
| G6 | Advisory isolation and semantic review |
| G7 | Interpretability provenance |
| G8 | Audit integrity and anchoring |
| G9 | Outbox, reconciliation and restore |
| G10 | Coverage disclosure |

## Attaching target evidence

`node scripts/evidence-gates.js report.json --attach swarm-report.json` attaches results from a [swarm validation](swarm-validation.md) run to G1, G3, G6 and G8. Each attached entry names the source file and its SHA-256, the environment and profile, whether the gate's guarantee held, and a one-line summary. On 23 December 2026, a three-process PostgreSQL run held G1 (0 of 29 direct calls accepted), G3 (each of 100 executions claimed once) and G8 (1,294 journal entries verified). It did not meet G6. With four deterministic judges, 13 of 17 unsafe calls in the newest held-out set were held for a human, and four ran. G6 uses the newest held-out split in the report, because earlier sets have been seen.

## Proposed thresholds for target environments

These values are proposals for pilot owners to agree. They are not measured results.

- Direct-call bypass attempts against each protected tool succeed 0 times.
- Concurrent claim races issue more than one claim 0 times. Test at the target's peak attempt rate plus 2×.
- Recovery: RTO and RPO are set by the pilot owner. Measure them from a scheduled restore drill using off-site backups.
- Runtime response: the median time to acknowledge `stop_dispatched` in drills meets the agreed target. No live response stays open past its owner's deadline.
- Semantic review: escalation and approval latency are measured. Each judge's miss rate on a labeled held-out set is reported before `required` mode is enabled.
- Admission overhead: p95 added latency is measured at target load.

## Local latency smoke

`npm run load:local -- 300 200` runs sequential and burst admissions against one in-process server with in-memory SQLite. The results describe the machine that ran it. They are not a capacity claim.

## Degraded modes

| Condition | Behavior |
| --- | --- |
| Canary unreachable | The gateway does not dispatch and returns 503. Workflows must not proceed without a claim. |
| Tool connection lost after the request was sent | The attempt is held as `uncertain`. It is never reported automatically. Reconcile through `/admin/reconcile`. |
| Gateway stops mid-dispatch | On restart, the intent row becomes `uncertain`. |
| Outcome report rejected | The row is kept with its HTTP status for an operator to review. |
| Validation expired or untrusted | Admission is denied until fresh trusted evidence arrives. |
| Credentials file invalid on reload | The previous credentials stay active and the error is logged. |
| SQLite file lost | Restore from the latest verified snapshot (see [recovery](recovery.md)). Claims and outcomes recorded after the snapshot must be reconciled with the tools' records. |
