import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { verifyEvidence } from '../src/evidence.js';

test('independent oversight follows the current mapped versions and evidence lifetime', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function api(route, role, body, status = 200) {
    const response = await fetch(base + route, {
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'billing', model: 'sample@1', infrastructure: 'cloud',
    harness: 'adapter', workflow: 'billing', tier: 'sandbox' };
  const mapping = { framework: 'Internal assurance', reference: 'ACT-01', title: 'Refund oversight',
    owner: 'Risk team', deployment: scope.deployment, action: 'refund', cadenceDays: 1 };
  const policy = { ...scope, maxAgeMinutes: 1440, paused: false };
  await api('compliance/requirements', 'operator', mapping, 409);
  await api('policies', 'operator', policy);
  await api('controls', 'operator', { action: 'refund', requireApproval: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'evaluation 1' });
  const requirement = await api('compliance/requirements', 'operator', mapping);
  const dashboard = async () => (await api('dashboard', 'operator')).compliance[0];
  assert.equal((await dashboard()).status, 'unassessed');
  const listing = await api('compliance/requirements', 'verifier');
  assert.equal(listing.requirements[0].id, requirement.id);
  await api('compliance/requirements', 'ingest', null, 403);
  assert.equal((await api('compliance/requirements', 'operator', mapping)).version, 1);

  const event = { ...scope, id: 'refund-1', action: 'refund', actionDigest: 'a'.repeat(64) };
  assert.equal((await api('gates', 'ingest', event)).decision, 'allow');
  await api('claims', 'ingest', event, 201);
  assert.equal((await api('events', 'ingest', {
    ...event, agent: 'billing-agent', outcome: 'succeeded', occurredAt: new Date().toISOString(),
  }, 201)).result, 'passed');
  const assessment = { id: requirement.id, version: 1, policyVersion: 1, controlVersion: 1,
    verdict: 'pass', eventId: event.id, note: 'Reviewed action scope and current control evidence.' };
  await api('compliance/assessments', 'operator', assessment, 403);
  await api('compliance/assessments', 'verifier', { ...assessment, eventId: undefined }, 400);
  await api('compliance/assessments', 'verifier', { ...assessment, eventId: 'missing' }, 409);
  await api('compliance/assessments', 'verifier', { ...assessment, policyVersion: 2 }, 409);
  await api('compliance/assessments', 'verifier', assessment);
  assert.equal((await dashboard()).status, 'pass');

  t.mock.timers.tick(86_400_000);
  assert.equal((await dashboard()).status, 'stale');
  await api('compliance/assessments', 'verifier', assessment, 409);
  await api('compliance/assessments', 'verifier', { ...assessment, verdict: 'insufficient', eventId: null });
  assert.equal((await dashboard()).status, 'insufficient');

  await api('controls', 'operator', { action: 'refund', requireApproval: true });
  assert.equal((await dashboard()).status, 'stale');
  await api('compliance/assessments', 'verifier', { ...assessment, controlVersion: 2 }, 409);
  const revised = await api('compliance/requirements', 'operator', { ...mapping, owner: 'Assurance team' });
  assert.equal(revised.version, 2);
  await api('compliance/assessments', 'verifier', { ...assessment, controlVersion: 2 }, 409);
  const evidence = await api('evidence', 'verifier');
  assert.equal(verifyEvidence(evidence).entries, evidence.entries.length);
  assert.equal(evidence.entries.filter(entry => entry.kind === 'compliance.requirement_published').length, 2);
  assert.equal(evidence.entries.filter(entry => entry.kind === 'compliance.assessed').length, 2);
});
