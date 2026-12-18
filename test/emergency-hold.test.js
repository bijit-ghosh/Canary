import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { verifyEvidence } from '../src/evidence.js';

test('emergency hold isolates the deployment and permanently invalidates pending allow gates', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-17T00:00:00.000Z') });
  Object.assign(process.env, {
    CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789',
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function api(route, role, body, expected = 200) {
    const response = await fetch(base + route, {
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET',
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { model: 'example@1', infrastructure: 'private', harness: 'adapter', workflow: 'payments',
    tier: 'sandbox' };
  const policy = { ...scope, maxAgeMinutes: 60, paused: false };
  const validation = { version: 1, check: 'capability', verdict: 'pass', evidence: 'Tested before hold.' };
  await api('controls', 'operator', { action: 'refund', requireApproval: false });
  for (const deployment of ['payments', 'other']) {
    await api('policies', 'operator', { ...policy, deployment });
    await api('validations', 'verifier', { ...validation, deployment });
  }

  const action = { ...scope, deployment: 'payments', action: 'refund', actionDigest: 'a'.repeat(64) };
  const pending = { ...action, id: 'pending-refund' };
  assert.equal((await api('gates', 'ingest', pending)).decision, 'allow');
  const unrelated = { ...action, deployment: 'other', id: 'unrelated-refund' };
  assert.equal((await api('gates', 'ingest', unrelated)).decision, 'allow');

  const hold = { deployment: 'payments', reason: 'Upstream reconciliation failed.',
    evidence: 'Incident bridge reference PAY-42.', requestId: 'hold-42' };
  await api('incidents/hold', 'verifier', hold, 403);
  await api('incidents/hold', 'operator', { ...hold, deployment: 'unknown' }, 404);
  await api('incidents/hold', 'operator', { ...hold, evidence: ' ' }, 400);
  const incident = await api('incidents/hold', 'operator', hold);
  assert.equal(incident.status, 'open');
  assert.equal(incident.replay, false);
  assert.equal((await api('incidents/hold', 'operator', hold)).replay, true);
  await api('incidents/hold', 'operator', { ...hold, evidence: 'Conflicting evidence' }, 409);

  assert.equal((await api('gates', 'ingest', { ...action, id: 'held' })).reason, 'Active safety incident');
  assert.equal((await api('claims', 'ingest', pending, 409)).reason, 'Gate invalidated by an emergency hold');
  assert.ok((await api('gates/' + pending.id, 'ingest')).invalidation.emergency_hold_id);
  assert.equal((await api('claims', 'ingest', unrelated, 201)).decision, 'allow');

  await api('incidents/contain', 'operator', { id: incident.id, note: 'Contained first alert.' });
  const second = await api('incidents/hold', 'operator', { ...hold, requestId: 'hold-43', reason: 'New evidence.' });
  assert.equal(second.id, incident.id);
  assert.equal(second.status, 'open');
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Tried first containment.' }, 409);
  await api('incidents/contain', 'operator', { id: incident.id, note: 'Contained both alerts.' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Validation predates containment.' }, 409);
  t.mock.timers.tick(1000);
  await api('validations', 'verifier', { ...validation, deployment: 'payments', evidence: 'Fresh retest.' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Reviewed fresh validation.' });

  assert.equal((await api('claims', 'ingest', pending, 409)).reason, 'Gate invalidated by an emergency hold');
  assert.equal((await api('gates', 'ingest', { ...action, id: 'after-clearance' })).decision, 'allow');
  assert.equal((await api('incidents/hold', 'operator', hold)).status, 'resolved');
  const { signals } = await api('incidents/' + incident.id + '/evidence', 'verifier');
  assert.equal(signals.length, 2);
  assert.deepEqual(signals.map(signal => signal.kind), ['emergency_hold', 'emergency_hold']);
  assert.equal(signals[0].evidence.evidence, hold.evidence);

  const evidence = await api('evidence', 'verifier');
  assert.equal(verifyEvidence(evidence).entries, evidence.entries.length);
  const holds = evidence.entries.filter(entry => entry.kind === 'incident.emergency_hold_declared');
  assert.deepEqual(holds.map(entry => JSON.parse(entry.data).invalidated_gate_count), [1, 0]);
});
