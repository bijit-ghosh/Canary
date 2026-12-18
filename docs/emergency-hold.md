# Emergency deployment holds

An operator can declare an emergency hold from the incident panel or send `POST /api/incidents/hold` with the registered `deployment`, a `reason`, an `evidence` reference, and an optional `requestId`. Repeat the same request ID and details after a delivery timeout. Identical retries return the existing incident. Reusing an ID with different details returns a conflict.

The hold blocks new admissions for that deployment and invalidates unclaimed, unexpired allows from before the hold. Those allows stay invalid after incident resolution. Canary records the hold and triggering evidence in the incident and journal. Other deployments keep their existing admission state.

Stop already claimed or running actions through the enterprise workflow or downstream tool controls. Reconcile their outcomes with the system of record. Contain the incident through the usual operator workflow, obtain fresh passing validation, and have an independent verifier clear the incident. Start any retry with a new attempt ID after reconciliation.

[Incident runbook](operations.md#incident-runbook) · [Approval revocation for a single attempt](approval-revocation.md)
