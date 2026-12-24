# Integration API

A machine-readable [OpenAPI 3.1 description](openapi.json) covers every route below, with the roles each accepts in `x-canary-roles`. A running server serves it at `GET /openapi.json` for client generators and API gateways. `scripts/openapi.js --check` fails when a server route is undescribed, and a contract test calls every route with every role's key to confirm the documented roles are the enforced ones.

Send bearer credentials as `Authorization: Bearer <key>`. Send JSON POST bodies with `Content-Type: application/json`. Request bodies are limited to 16 KiB. Identifiers and ordinary text fields are limited to 120 characters. Evidence and remediation or review notes support up to 2,000 characters.

| Method and path | Role | Request |
| --- | --- | --- |
| `GET /api/pilots/profiles` | Operator | [Sector baseline catalog](regulated-pilot.md#install) |
| `POST /api/pilots/install` | Operator | [Scoped paused-sandbox install](regulated-pilot.md#install) |
| `GET /api/claim-budgets`, `POST /api/claim-budgets` | Operator or verifier for reads, operator for writes | [Rolling claim limits](claim-budgets.md) |
| `GET /api/intent/rules`, `POST /api/intent/rules`, `POST /api/intent/attestations` | Operator or verifier for reads, operator for rules, verifier for attestations | [Consent-backed intent controls](intent-guardrails.md) |
| `POST /api/coverage/reconcile` | Verifier | [Independent action observations](coverage-review.md) |
| `POST /api/policies/regressions` | Operator | [Read-only candidate policy test cases](coverage-review.md) |
| `POST /api/policies/simulate` | Operator | [Candidate policy and action control simulation](policy-simulation.md) |
| `GET /api/risks` | Operator or verifier | [Risk register and follow-up state](risk.md) |
| `POST /api/risks`, `/api/risks/treat` | Operator | [Risk creation and treatment](risk.md) |
| `POST /api/risks/review` | Verifier | [Independent risk review](risk.md) |
| `GET /api/monitoring` | Operator or verifier | [Prioritized monitoring signals](monitoring.md) |
| `GET /api/metrics?days=7` | Operator or verifier | [1-, 7-, or 30-day assurance metrics](metrics.md) |
| `POST /api/policies` | Operator | `deployment`, `model`, `infrastructure`, `harness`, `workflow`, `tier`, integer `maxAgeMinutes`, boolean `paused` |
| `POST /api/validations` | Verifier | `deployment`, integer policy `version`, `check` (`capability`, `safety`, `operational`), `verdict` (`pass`, `fail`), `evidence`, and [signed attestation for protected deployments](validation-attestation.md) |
| `POST /api/controls` | Operator | `action`, boolean `requireApproval` |
| `POST /api/approval-requests`, `GET /api/approval-requests/{id}` | Ingest | [Submit and poll a risk-tiered approval](human-approval.md) |
| `GET /api/approval-requests`, `POST /api/approval-requests/decide` | Operator | [Read and decide pending human reviews](human-approval.md) |
| `POST /api/approvals/revoke` | Operator | [Reserved event ID and revocation rationale](approval-revocation.md) |
| `POST /api/approvals` | Operator | Reserved action `id`, `workflow`, `action`, `reference`, `actionDigest` |
| `POST /api/gates` | Ingest | Reserved action `id`, `deployment`, `tier`, `workflow`, `action`, `model`, `infrastructure`, `harness`, `actionDigest`, optional `approvalRef` |
| `GET /api/gates/{id}` | Ingest | Historical gate decision and any claim record for a URL-encoded action ID |
| `POST /api/admissions` | Ingest | [Atomic gate and execution claim](atomic-admission.md), with a claim receipt |
| `POST /api/claims` | Ingest | Reserved action `id` and `actionDigest`. A 201 response includes a signed [claim receipt](tool-boundary.md#claim-receipts) |
| `GET /api/receipts/keys` | None | Published Ed25519 receipt keys with key IDs |
| `GET /readyz` | None | 200 when ready, 503 while draining |
| `POST /api/probes`, `POST /api/probes/retire` | Operator | Register or retire a [runtime interpretability probe](interpretability.md#runtime-probes) backed by a validated finding |
| `POST /api/probe-readings` | Advisor | A probe score for one attempt and exact action digest, before its claim |
| `GET /api/probes?deployment=` | Operator or verifier | Probe versions, active probes and calibration against outcomes |
| `POST /api/perimeter/systems` | Operator | Register an enterprise system inside the [perimeter](perimeter.md), its actions and how it enforces receipts |
| `POST /api/perimeter/probes` | Verifier | Record an unchanged boundary-probe report for a registered system |
| `GET /api/perimeter` | Operator, verifier or auditor | Each system's status (enforced, unverified, open or outside) and unmapped or exposed actions |
| `GET /metrics` | Operator, verifier or metrics key | [Prometheus metrics](observability.md) |
| `POST /api/events` | Ingest | Gate request fields plus `agent`, `outcome` (`succeeded`, `failed`), ISO 8601 `occurredAt` with timezone |
| `POST /api/remediate` | Operator | Original event `id`, `owner`, `note` |
| `POST /api/verify` | Verifier | Original event `id`, `decision` (`verify`, `reopen`), `note`, `retestId` for verification |
| `POST /api/incidents/triage` | Operator | Integer incident `id`, `owner`, `severity` (`critical`, `high`, `medium`, `low`) |
| `GET /api/incidents/{id}/evidence` | Operator or verifier | Structured incident signals and linked action or validation records |
| `POST /api/incidents/hold` | Operator | [Deployment, reason, and evidence reference](emergency-hold.md) |
| `POST /api/incidents/contain` | Operator | Integer incident `id`, `note` |
| `POST /api/incidents/resolve` | Verifier | Integer incident `id`, `note` |
| `GET /api/compliance/requirements` | Operator or verifier | [List mapped controls and latest assessments](compliance.md#api) |
| `POST /api/compliance/requirements` | Operator | [Compliance mapping fields](compliance.md#api) |
| `POST /api/compliance/assessments` | Verifier | [Versioned review and evidence fields](compliance.md#api) |
| `GET /api/dashboard` | Operator or verifier | Policies, recent validations and gates, incidents, controls, findings, and recent actions |
| `GET /api/evidence` | Operator, verifier, or optional auditor | Full journal export, [streamed](evidence-verification.md#large-journals) |

## Admission and delivery

1. The trusted adapter creates and freezes the exact action request, including target and arguments. Compute `actionDigest` as lowercase hexadecimal SHA-256 of the exact bytes the adapter will execute. If the adapter builds those bytes from structured data, use the same deterministic serialization for approval, admission, and execution. Keep the action body in the adapter and send only its digest to Canary. For approval-controlled actions, have the operator review the request and record its digest against the reserved action ID.
2. Call the gate. An HTTP 200 can contain a denial. Require an explicit `allow` before proceeding to the claim.
3. Immediately before dispatch, recompute the digest from the exact request, then call `POST /api/claims`. Execute only when that call returns 201 with `decision: "allow"` and an unexpired `expires_at`. The claim can start execution for at most five seconds and can expire sooner with its gate or validation. Claim denial returns 409 with a reason. Use the reserved ID as the downstream idempotency key alongside the single-use claim.
4. Treat timeouts as blocked. A historical gate lookup can reconcile state, and neither the lookup nor a duplicate claim authorizes execution. If you cannot establish whether a prior side effect occurred, reconcile upstream before deciding whether a new action attempt is safe.

- Use the same scope and ID in both the gate request and the outcome. Set `occurredAt` to the actual start time and synchronize workflow and Canary clocks. Keep the original normalized outcome payload for retries. A new outcome returns 201, an identical retry returns 200, and conflicting reuse returns 409.
- Most API errors return a JSON string. Claim denials return a JSON object with `decision` and `reason`. HTTP 400 indicates invalid input, 401 missing or invalid credentials, 403 insufficient role, 404 a missing resource or route, 409 a conflict, 413 an oversized body, and 415 the wrong content type. Treat network and server errors as blocked for new execution. Retry outcome delivery with the same ID and body.
- In demo mode, the outcome endpoint also accepts audit-only events without deployment and tier fields for inspecting the original assurance workflow.

## Read operational state

Each deployment in `GET /api/dashboard` includes `blockers`, `active_incident_id`, `next_validation_expiry`, and `validation_checks`. Check statuses in this response are `missing`, `failed`, `expired`, `expiring`, or `current`. The next expiry is the earliest deadline among current or expiring required checks, or null when none are passing.

Incidents include current `owner` and `severity` values, which are null before triage. Operators can update those values while an incident is open or contained. The evidence response returns signals in recording order. Each signal includes `kind`, `source_id`, `reason`, `recorded_at`, and a linked `evidence` record when available. A historical incident without structured source links returns an empty list.

## Try a gated workflow

Start Canary with `npm run demo`. Run this example in another terminal. It registers a new deployment, records an independent validation, and gates a harmless local action.

```sh
node --input-type=module <<'JS'
import { createHash, randomUUID } from 'node:crypto';

const id = randomUUID();
const scope = {
  deployment: 'example-' + id,
  model: 'example-model@1',
  infrastructure: 'local',
  harness: 'example-adapter',
  workflow: 'documentation-demo',
  tier: 'sandbox',
};
async function post(route, role, body) {
  const response = await fetch('http://127.0.0.1:3000/api/' + route, {
    method: 'POST',
    headers: {
      Authorization: 'Bearer demo-' + role,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(route + ': ' + JSON.stringify(result));
  return result;
}

const policy = await post('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
await post('validations', 'verifier', {
  deployment: scope.deployment, version: policy.version,
  check: 'capability', verdict: 'pass', evidence: 'Local documentation example',
});
const action = 'print_demo_message';
await post('controls', 'operator', { action, requireApproval: false });
const payload = JSON.stringify({ message: 'Example action executed' });
const actionDigest = createHash('sha256').update(payload).digest('hex');
const attempt = { ...scope, id, action, actionDigest };
const gate = await post('gates', 'ingest', attempt);
if (gate.decision !== 'allow' || !(Date.parse(gate.expires_at) > Date.now())) {
  throw new Error('Execution blocked: ' + gate.reason);
}

const claim = await post('claims', 'ingest', { id, actionDigest });
if (claim.decision !== 'allow' || !(Date.parse(claim.expires_at) > Date.now())) {
  throw new Error('Execution claim unavailable or expired');
}
const occurredAt = new Date().toISOString();
console.log(JSON.parse(payload).message);
const result = await post('events', 'ingest', {
  ...attempt, agent: 'documentation-example', occurredAt, outcome: 'succeeded',
});
console.log(result.result, result.reason);
if (result.result !== 'passed') process.exitCode = 1;
JS
```

For live integrations, separate the workflow, operator, and verifier credentials and use a durable delivery queue for outcomes.
