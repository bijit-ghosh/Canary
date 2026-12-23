# Monitoring and alignment signals

Canary combines operational signals for operators and verifiers. Open **Monitoring and alignment signals** in the dashboard or poll `GET /api/monitoring` with an operator or verifier credential. For a named principal, allow `GET /api/monitoring`.

| Signal | Meaning |
| --- | --- |
| Incident hold | The deployment has an active incident awaiting containment or independent clearance. |
| Required validation | A deployment check is missing, failed, untrusted, expired, or approaching expiry. |
| Compliance evidence | A mapped requirement is unassessed or its latest review has failed, is insufficient, or has become stale. |
| Exhausted run budget | An open run on the current agent revision has consumed all authorized action units. |
| Overdue outcome | One or more claims expired at least five minutes ago and Canary has received no corresponding outcome. |
| Perimeter open (critical) | The latest [boundary probe](perimeter.md) of a registered system was accepted without a valid receipt. |
| Unmapped action (high) | Canary admitted an action that no registered system serves. |
| Perimeter unverified or outside (medium) | A system has no current probe, or is registered as not behind Canary. |

The API returns the snapshot time, stable signal IDs, priority, total count, and up to 100 signals. An overdue outcome calls for reconciliation against the system of record. A late outcome clears that delivery gap when it is recorded, and Canary’s normal assessment and incident checks still apply. Use [alert webhook forwarding](alert-webhook.md) to poll the API and deliver severity-filtered summaries, or integrate your own incident destination.

These signals express alignment to organizational policy and evidence requirements. Use [candidate-policy regressions](coverage-review.md) to challenge expected restrictions, and compare independent tool observations with Canary evidence to assess workflow coverage. Detection of model-behavior drift requires evaluations and observations beyond these operational signals.
