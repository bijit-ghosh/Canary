import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createCanaryClient, digestAction } from '../src/client.js';
import { verifyEvidence } from '../src/evidence.js';

test('atomic admission preserves denial evidence, scope checks, and one claim per action', async t => {
  const adapterKey = 'named-adapter-test-key-0123456789';
  const directory = await mkdtemp(join(tmpdir(), 'canary-admission-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const credentials = join(directory, 'principals.json');
  await writeFile(credentials, JSON.stringify({ version: 1, principals: [{
    id: 'billing-adapter', role: 'ingest', keySha256: digestAction(adapterKey),
    allow: ['POST /api/admissions', 'POST /api/events'], deployments: ['billing'],
  }] }));
  Object.assign(process.env, {
    CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789',
    CANARY_CREDENTIALS_FILE: credentials,
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const baseUrl = 'http://127.0.0.1:' + server.address().port;

  async function api(route, role, body, expected = 200) {
    const response = await fetch(baseUrl + '/api/' + route, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'billing', model: 'sample@1', infrastructure: 'cloud',
    harness: 'billing-adapter', workflow: 'refunds', tier: 'sandbox' };
  const attempt = { ...scope, id: 'billing-1', action: 'refund' };
  const payload = Buffer.from('refund-request');
  const actionDigest = digestAction(payload);
  const ingestion = createCanaryClient({ baseUrl, key: adapterKey });
  await api('policies', 'operator', { ...scope, paused: false, maxAgeMinutes: 60 });
  await api('policies', 'operator', { ...scope, deployment: 'other', paused: false, maxAgeMinutes: 60 });
  await api('controls', 'operator', { action: attempt.action, requireApproval: true });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'Capability proof' });

  await api('admissions', 'operator', { ...attempt, actionDigest }, 403);
  await assert.rejects(ingestion.admitAtomic({ ...attempt, id: 'cross-scope', deployment: 'other' }, payload),
    error => error.status === 403);
  await assert.rejects(ingestion.admitAtomic({ ...attempt, id: 'no-approval' }, payload),
    { status: 409, message: 'Missing or invalid prior approval' });
  const denied = await api('gates/no-approval', 'ingest');
  assert.equal(denied.decision, 'deny');
  assert.equal(denied.claim, undefined);

  await api('approvals', 'operator', { ...attempt, actionDigest, reference: 'approval-1' });
  const approved = { ...attempt, approvalRef: 'approval-1' };
  const results = await Promise.allSettled([
    ingestion.admitAtomic(approved, payload), ingestion.admitAtomic(approved, payload),
  ]);
  const successful = results.filter(result => result.status === 'fulfilled');
  assert.equal(successful.length, 1);
  assert.equal(successful[0].value.actionDigest, actionDigest);
  assert.equal(results.find(result => result.status === 'rejected').reason.status, 409);
  const stored = await api('gates/' + attempt.id, 'ingest');
  assert.equal(stored.claim.control_version, stored.control_version);
  assert.equal(stored.claim.expires_at, successful[0].value.expiresAt);
  assert.equal((await ingestion.report({ ...approved, actionDigest, agent: 'billing-adapter',
    outcome: 'succeeded', occurredAt: stored.claim.claimed_at })).result, 'passed');

  const exported = await api('evidence', 'verifier');
  assert.equal(verifyEvidence(exported).entries, exported.entries.length);
  const changes = exported.entries.filter(entry => entry.actor === 'ingest:billing-adapter')
    .map(entry => ({ kind: entry.kind, ...JSON.parse(entry.data) }));
  assert.deepEqual(changes.map(entry => [entry.kind, entry.event_id ?? entry.id]), [
    ['gate.decision', 'no-approval'], ['gate.decision', attempt.id], ['execution.claimed', attempt.id],
    ['event.assessed', attempt.id],
  ]);
});
