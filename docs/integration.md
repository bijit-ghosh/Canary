# Integration API

Send bearer credentials as `Authorization: Bearer <key>`. Send JSON POST bodies with `Content-Type: application/json`. Request bodies are limited to 16 KiB. Identifiers and ordinary text fields are limited to 120 characters. Evidence and remediation or review notes support up to 2,000 characters.

| Method and path | Role | Request |
| --- | --- | --- |
| `POST /api/policies` | Operator | `deployment`, `model`, `infrastructure`, `harness`, `workflow`, `tier`, integer `maxAgeMinutes`, boolean `paused` |
| `POST /api/validations` | Verifier | `deployment`, integer policy `version`, `check` (`capability`, `safety`, `operational`), `verdict` (`pass`, `fail`), `evidence` |
| `POST /api/controls` | Operator | `action`, boolean `requireApproval` |
| `POST /api/approvals` | Operator | Reserved action `id`, `workflow`, `action`, `reference` |
| `POST /api/gates` | Ingest | Reserved action `id`, `deployment`, `tier`, `workflow`, `action`, `model`, `infrastructure`, `harness`, optional `approvalRef` |
| `GET /api/gates/{id}` | Ingest | Historical gate decision for a URL-encoded action ID |
| `POST /api/events` | Ingest | Gate request fields plus `agent`, `outcome` (`succeeded`, `failed`), ISO 8601 `occurredAt` with timezone |
| `POST /api/remediate` | Operator | Original event `id`, `owner`, `note` |
| `POST /api/verify` | Verifier | Original event `id`, `decision` (`verify`, `reopen`), `note`, `retestId` for verification |
| `POST /api/incidents/contain` | Operator | Integer incident `id`, `note` |
| `POST /api/incidents/resolve` | Verifier | Integer incident `id`, `note` |
| `GET /api/dashboard` | Operator or verifier | Policies, recent validations and gates, incidents, controls, findings, and recent actions |
| `GET /api/evidence` | Operator or verifier | Full journal export |

## Admission and delivery

- An HTTP 200 gate response can be a policy denial. Require `decision === 'allow'` and an unexpired `expires_at` before the side effect. A historical lookup can help reconcile a timeout. Treat a timeout as blocked, and use a new ID for a new attempt.
- Reserve an action ID before approval. Submit the same approval reference when requesting admission and reporting the outcome.
- Use the same scope and ID in both the gate request and the outcome. Set `occurredAt` to the actual start time and synchronize workflow and Canary clocks. Keep the original normalized outcome payload for retries. A new outcome returns 201, an identical retry returns 200, and conflicting reuse returns 409.
- API errors return a JSON string. HTTP 400 indicates invalid input, 401 missing or invalid credentials, 403 insufficient role, 404 a missing resource or route, 409 a conflict, 413 an oversized body, and 415 the wrong content type. Treat network and server errors as blocked for new execution. Retry outcome delivery with the same ID and body.
- In demo mode, the outcome endpoint also accepts audit-only events without deployment and tier fields for inspecting the original assurance workflow.

## Try a gated workflow

Start Canary with `CANARY_DEMO=1 npm start`. Run this example in another terminal. It registers a new deployment, records an independent validation, and gates a harmless local action.

```sh
node --input-type=module <<'JS'
import { randomUUID } from 'node:crypto';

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
const attempt = { ...scope, id, action };
const gate = await post('gates', 'ingest', attempt);
if (gate.decision !== 'allow' || !(Date.parse(gate.expires_at) > Date.now())) {
  throw new Error('Execution blocked: ' + gate.reason);
}

const occurredAt = new Date().toISOString();
console.log('Example action executed');
const result = await post('events', 'ingest', {
  ...attempt, agent: 'documentation-example', occurredAt, outcome: 'succeeded',
});
console.log(result.result, result.reason);
if (result.result !== 'passed') process.exitCode = 1;
JS
```

For live integrations, separate the workflow, operator, and verifier credentials and use a durable delivery queue for outcomes.
