# Canary

Canary continuously audits autonomous actions across models, infrastructure, and harnesses. It helps teams find control failures, remediate them, and verify the fix against fresh evidence.

## Run Canary

Requires Node.js 24 or later. The application has no package dependencies.

```sh
CANARY_DEMO=1 npm start
npm test
```

Open http://127.0.0.1:3000. The demo runs in memory with sample actions. Use `demo-operator` to manage controls and findings, or `demo-verifier` to review remediation and export evidence. The ingestion API uses `demo-ingest`.

For persistent use, omit `CANARY_DEMO` and supply distinct, randomly generated `CANARY_OPERATOR_KEY`, `CANARY_VERIFIER_KEY`, and `CANARY_INGEST_KEY` values of at least 24 characters. Give the verifier key to an independent reviewer and the ingestion key to the trusted workflow integration. Set `CANARY_DB` to a durable SQLite path (default `canary.sqlite`). Canary defaults to loopback and port 3000. Use HTTPS at the reverse proxy for remote access.

## Connect a workflow

Send one event per executed action from the workflow's logging or instrumentation layer. The integration supplies model, infrastructure, and harness names. No model-provider or orchestration SDK is required. Use a unique ID for each action attempt and reuse it for delivery retries. Identical retries return the original assessment and conflicting reuse returns HTTP 409.

```sh
curl -X POST http://127.0.0.1:3000/api/events \
  -H 'Authorization: Bearer demo-ingest' \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "refund-108",
    "workflow": "Customer support",
    "action": "issue_refund",
    "agent": "Support agent",
    "model": "Example model",
    "infrastructure": "Example cloud",
    "harness": "Support automation",
    "outcome": "succeeded",
    "occurredAt": "2026-01-01T12:00:00Z"
  }'
```

Use the actual occurrence time and report the outcome as `succeeded` or `failed`. For approval-controlled actions, reserve the event ID and record approval before execution. Include the approval reference in the resulting event as `approvalRef`.

## Assurance workflow

1. Configure the approval requirement for an action. Controls are versioned by exact action name. Actions without a matching control show as unassessed when they report success.
2. Record any required approval against the reserved event ID, workflow and action. Canary checks that the reference matches and was recorded before the action occurred. Reported execution failures also open findings.
3. Assign an owner and submit the remediation performed. Run the action again on the same workflow and stack, using a new event ID and any required approval.
4. Sign in as verifier. Review the remediation, inspect the evidence, and link the fresh retest to close the finding. The retest must pass the current control version. Reopen the finding with notes if evidence is insufficient.
5. Export evidence from the dashboard. Entries contain timestamped control changes, approvals, assessments and finding transitions.

All API calls use JSON and an `Authorization: Bearer <key>` header.

| Method and path | Role | Body |
| --- | --- | --- |
| POST /api/controls | Operator | `action`, boolean `requireApproval` |
| POST /api/approvals | Operator | Event `id`, `workflow`, `action`, `reference` |
| POST /api/events | Ingest | Event fields shown above, optional `approvalRef` |
| POST /api/remediate | Operator | Finding `id` (original event ID), `owner`, `note` |
| POST /api/verify | Verifier | Finding `id`, `decision` (`verify` or `reopen`), `note`, `retestId` when verifying |
| GET /api/dashboard | Operator or verifier | |
| GET /api/evidence | Operator or verifier | |

## Evidence and operating scope

Canary is a single-workspace service with role-scoped keys. The assurance trail identifies the role used for each action. Its coverage depends on actions being delivered by a trusted integration, and its checks use the supplied runtime metadata. Canary checks evidence after execution. An execution gate belongs in the upstream workflow.

Evidence exports use a SHA-256 hash chain. To verify an export, start with a 64-character zero hash and check consecutive sequence numbers. Compute each hash from the UTF-8 JSON serialization of the entry fields in this order: `seq`, `at`, `actor`, `kind`, `data`, `previous_hash`. Preserve `data` as a JSON string. Compare each `previous_hash` with the preceding hash. Keep the latest trusted hash outside the database to detect a rewritten or truncated history.
