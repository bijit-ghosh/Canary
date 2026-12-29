# Human approval for sensitive actions

Set a control’s `reviewTier` to `high` or `critical` with `requireApproval: true`. High-risk requests expire in 15 minutes. Critical requests expire in five. A human operator reviews the exact JSON, blast radius, and rollback plan and records an approval or denial with a rationale. Operators can load pending requests from the dashboard’s **Human approval queue** or query the API.

Canary binds the reviewed bytes and the decision to an attempt ID, deployment, action, and current policy and control versions. A manual pre-approval cannot replace review for a risk-tiered action. Before dispatch, both gate and claim check the approval’s scope and expiry. Changes to the policy or control require a new review. Existing single-attempt approval revocation and deployment holds remain available.

## Gateway workflow

1. Send `POST /approval-requests` to the configured gateway, with the caller bearer credential and an `Idempotency-Key`. Provide JSON fields `actionJson` (a string containing the exact action JSON, up to 4096 bytes), `blastRadius`, and `rollbackPlan`.
2. Poll `GET /approval-requests/{id}` with the caller credential. After the operator approves, use the returned `approval_ref`. A pending review can become approved under the same attempt ID. Denied or expired reviews require a new attempt and review.
3. Send `POST /execute` with the same attempt ID in `Idempotency-Key`, the reference in `Canary-Approval`, and the exact original JSON as the request body. Add the run reference when the deployment requires one. The gateway checks Canary before dispatch.

Use one gateway action, one scoped ingestion credential, and one downstream credential available only to the gateway. The gateway also needs `POST /api/approval-requests` and `GET /api/approval-requests/*` for the review flow. [Gateway and direct-access prerequisites](tool-gateway.md)

| Canary API | Role | Purpose |
| --- | --- | --- |
| `POST /api/approval-requests` | Ingest | Create a review with the same gateway fields plus `id`, `deployment`, and `action`. |
| `GET /api/approval-requests/{id}` | Ingest | Poll state, expiry, and approval reference within authorized deployment scope. |
| `GET /api/approval-requests` | Operator | Load the first 100 active pending reviews, ordered by expiry, with the exact action. |
| `POST /api/approval-requests/decide` | Operator | Record `id`, `decision` (`approved` or `denied`), and `note`. |

For actions whose damage cannot be undone, add a [cooling-off window](cooling-off.md): an approved action then waits before it can run, and an operator can still veto it.

The review database contains proposed action bytes and context. Use a restricted database volume and approved retention controls, and keep credentials and sensitive data out of reviewed arguments and notes. Audit journal records contain the action digest and decision context. The dashboard and polling API are the notification surfaces for this release.
