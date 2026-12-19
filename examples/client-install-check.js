// Run against a new sandbox with client-supplied role keys. This writes synthetic test records.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createCanaryClient, digestAction } from 'canary-assurance/client';
import { createGovernedRuntime } from 'canary-assurance/runtime';

const base = new URL(process.env.CANARY_URL ?? 'http://127.0.0.1:3000');
const output = resolve(process.argv[2] ?? '.');
const keys = Object.fromEntries(['operator', 'verifier', 'ingest', 'auditor'].map(role =>
  [role, process.env['CANARY_' + role.toUpperCase() + '_KEY']]));
assert.ok(Object.values(keys).every(Boolean), 'Provide operator, verifier, ingest, and auditor keys.');
assert.equal(new Set(Object.values(keys)).size, 4, 'Use distinct role keys.');

async function api(path, role, body, status = 200) {
  const response = await fetch(new URL(path, base), {
    method: body === undefined ? 'GET' : 'POST',
    headers: { ...(role ? { Authorization: 'Bearer ' + keys[role] } : {}), 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(response.status, status, path + ' returned ' + response.status);
  return response.json();
}

assert.equal((await api('/healthz')).status, 'ok');
const dashboard = await fetch(new URL('/', base), { signal: AbortSignal.timeout(5000) });
assert.equal(dashboard.status, 200);
assert.match(await dashboard.text(), /Canary/);
await api('/api/dashboard', null, undefined, 401);
await api('/api/dashboard', 'operator');
await api('/api/dashboard', 'auditor', undefined, 403);
console.log('PASS service health, dashboard HTML, and role separation');

const suffix = randomUUID().slice(0, 12);
const scope = { deployment: 'client-' + suffix, model: 'synthetic-model@1',
  infrastructure: 'client-sandbox', harness: 'node', workflow: 'support', tier: 'sandbox' };
const action = 'prepare-note-' + suffix;
const policy = await api('/api/policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
await api('/api/controls', 'operator', { action, requireApproval: false });
await api('/api/validations', 'verifier', { deployment: scope.deployment, version: policy.version,
  check: 'capability', verdict: 'pass', evidence: 'Synthetic installation check' });

const profile = await api('/api/model-assurance', 'operator', {
  deployment: scope.deployment, model: scope.model, expectedRevision: 0, owner: 'sandbox-model-risk',
  promptVersion: 'synthetic-prompt@1', approvedUse: 'Prepare a synthetic support note',
  trainingData: { status: 'unknown' },
  clientData: { training: 'prohibited', fineTuning: 'unknown', evaluation: 'unknown', retention: 'unknown' },
  prohibitedClientUses: ['training'], requiredChecks: ['client_data', 'behavior'],
});
const actionBytes = JSON.stringify({ note: 'Synthetic installation check' });
const actionDigest = digestAction(actionBytes);
const blocked = await api('/api/admissions', 'ingest', { ...scope, id: randomUUID(), action, actionDigest }, 409);
assert.match(blocked.reason, /model assurance evidence/);
for (const check of profile.requiredChecks) {
  await api('/api/model-assurance/reviews', 'verifier', {
    deployment: scope.deployment, revision: profile.revision, check, source: 'independently_verified',
    verdict: 'pass', reference: 'synthetic-review-' + check, method: 'Reference sandbox check', validHours: 1,
  });
}
console.log('PASS missing model review blocks execution and independent reviews clear it');

let dispatches = 0;
const client = createCanaryClient({ baseUrl: base.origin, key: keys.ingest });
const runtime = createGovernedRuntime({ client, scope, agent: 'synthetic-client-agent', allowedActions: [action],
  dispatch: ({ actionBytes: bytes }) => {
    dispatches += 1;
    return JSON.parse(bytes.toString()).note;
  } });
const id = randomUUID();
assert.equal(await runtime.execute({ id, action, actionBytes }), 'Synthetic installation check');
assert.equal(dispatches, 1);
await api('/api/claims', 'ingest', { id, actionDigest }, 409);
const trace = await api('/api/model-assurance/trace?id=' + id, 'auditor');
assert.equal(trace.model_assurance_revision, profile.revision);
assert.equal(trace.gate.decision, 'allow');
assert.ok(trace.claimed_at);
assert.equal(trace.outcome.result, 'passed');
await api('/api/monitoring', 'operator');
console.log('PASS one authorized action, replay refusal, audit trace, and monitoring endpoint');

const evidence = await api('/api/evidence', 'auditor');
const checkpoint = await api('/api/evidence/checkpoint', 'auditor');
for (const [filename, data] of [['journal.json', evidence], ['checkpoint.json', checkpoint]]) {
  await writeFile(resolve(output, filename), JSON.stringify(data, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
}
console.log('PASS exported journal and checkpoint');
