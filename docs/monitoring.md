# Monitoring and alignment signals

Canary combines operational signals for operators and verifiers. Open **Monitoring and alignment signals** in the dashboard or poll `GET /api/monitoring` with an operator or verifier credential. For a named principal, allow `GET /api/monitoring`.

| Signal | Meaning |
| --- | --- |
| Incident hold | The deployment has an active incident awaiting containment or independent clearance. |
| Required validation | A deployment check is missing, failed, untrusted, expired, or approaching expiry. |
| Compliance evidence | A mapped requirement is unassessed or its latest review has failed, is insufficient, or has become stale. |
| Exhausted run budget | An open run on the current agent revision has consumed all authorized action units. |
| Overdue outcome | One or more claims expired at least five minutes ago and Canary has received no corresponding outcome. |

The API returns the snapshot time, stable signal IDs, priority, total count, and up to 100 signals. An overdue outcome calls for reconciliation against the system of record. A late outcome clears that delivery gap when it is recorded, and Canary’s normal assessment and incident checks still apply. Connect enterprise polling or alert routing to the API and use the IDs to correlate snapshots.

These signals express alignment to organizational policy and evidence requirements. Use [candidate-policy regressions](coverage-review.md) to challenge expected restrictions, and compare independent tool observations with Canary evidence to assess workflow coverage. Detection of model-behavior drift requires evaluations and observations beyond these operational signals.
