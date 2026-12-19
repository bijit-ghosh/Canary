// Connect an agent to a running Canary service, as shown in the README.
// Start the service first with `npm run demo`, then run `node examples/integrate.js`.
// CANARY_URL defaults to http://127.0.0.1:3000; keys default to the demo keys.
import { randomUUID } from 'node:crypto';
import { createCanaryClient } from 'canary-assurance/client';
import { createGovernedRuntime } from 'canary-assurance/runtime';

const baseUrl = process.env.CANARY_URL ?? 'http://127.0.0.1:3000';
const keys = {
  operator: process.env.CANARY_OPERATOR_KEY ?? 'demo-operator',
  verifier: process.env.CANARY_VERIFIER_KEY ?? 'demo-verifier',
  ingest: process.env.CANARY_INGEST_KEY ?? 'demo-ingest',
};

async function api(route, key, body) {
  const response = await fetch(baseUrl + '/api/' + route, {
    method: 'POST', body: JSON.stringify(body),
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
  });
  const result = await response.json();
  if (!response.ok) throw new Error(route + ': ' + (result.error ?? response.status));
  return result;
}

const scope = {
  deployment: 'support-assistant', model: 'support-model@1',
  infrastructure: 'private-pilot', harness: 'node-adapter',
  workflow: 'support', tier: 'sandbox',
};

// 1. Once per deployment: an operator registers the policy and the action control,
//    and an independent verifier records a passing validation.
const policy = await api('policies', keys.operator, { ...scope, maxAgeMinutes: 60, paused: false });
await api('controls', keys.operator, { action: 'prepare-note', requireApproval: false });
await api('validations', keys.verifier, { deployment: scope.deployment, version: policy.version,
  check: 'capability', verdict: 'pass', evidence: 'Example capability review' });

// 2. In the agent: wrap the tool call so it only runs with a single-use claim for the exact bytes.
const client = createCanaryClient({ baseUrl, key: keys.ingest });
const runtime = createGovernedRuntime({
  client, scope,
  agent: 'support-agent',
  allowedActions: ['prepare-note'],
  dispatch: ({ actionBytes }) => JSON.parse(actionBytes.toString()).note,
});

// Use a unique ID per attempt. Attach approvalRef for approval-controlled actions.
const note = await runtime.execute({ id: randomUUID(), action: 'prepare-note',
  actionBytes: JSON.stringify({ note: 'Sample response' }) });
console.log('Allowed and recorded · ' + note);
