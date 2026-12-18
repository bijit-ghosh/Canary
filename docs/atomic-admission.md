# Request admission and a claim together

Use `POST /api/admissions` from a trusted adapter immediately before dispatch. Supply the same JSON as a [gate request](integration.md), including the reserved event ID, exact action digest, full deployment scope, optional approval reference, and agent run ID if required.

Canary evaluates the gate, records the decision, and issues a single-use claim in one database transaction. It records a denied gate even when it returns HTTP 409. A successful request returns HTTP 201 with the normal claim fields, including `event_id`, `action_digest`, `decision`, and `expires_at`. Check all of them before dispatching those bytes with the reserved ID as the downstream idempotency key.

An ingestion credential needs access to `POST /api/admissions` and the target deployment if it has deployment scope. Record outcomes through the same `POST /api/events` contract. The existing two-step gate and claim flow remains available for approvals and workflows that already use it.

The Node client exposes `admitAtomic(attempt, actionBytes)`, which verifies the response belongs to the reserved event ID and payload digest. A rejected, expired, or ambiguous response blocks dispatch. Treat a timeout as blocked. A historical gate lookup can help reconcile state, and only a fresh, successful response authorizes dispatch. If execution status is uncertain, reconcile upstream before creating another action attempt.
