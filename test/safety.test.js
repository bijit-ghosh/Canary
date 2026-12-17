import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('strict scaling, gate expiry, and incident containment and recovery', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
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
  async function api(path, role, body, status = 200) {
    const response = await fetch(base + path, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'release-1', model: 'model@1', infrastructure: 'cloud', harness: 'runner', workflow: 'billing' };
  const policy = { ...scope, tier: 'sandbox', maxAgeMinutes: 1, paused: false };
  const attempt = { ...scope, action: 'refund', tier: 'sandbox' };
  const validation = { deployment: scope.deployment, version: 1, check: 'capability', verdict: 'pass', evidence: 'run-42' };
  const outcome = () => ({ agent: 'billing-agent', outcome: 'succeeded', occurredAt: new Date().toISOString() });

  assert.match((await api('gates', 'ingest', { ...attempt, id: 'missing' })).reason, /Missing deployment/);
  await api('policies', 'operator', { ...policy, tier: 'production' }, 409);
  await api('policies', 'operator', policy);
  assert.equal((await api('events', 'ingest', {
    ...outcome(), id: 'no-gate', action: 'refund', ...Object.fromEntries(
      ['model', 'infrastructure', 'harness', 'workflow'].map(key => [key, scope[key]])),
  }, 201)).reason, 'Missing required execution gate');
  await api('policies', 'operator', { ...policy, tier: 'limited' }, 409);
  await api('controls', 'operator', { action: 'refund', requireApproval: true });
  await api('validations', 'operator', validation, 403);
  await api('validations', 'verifier', validation);
  assert.match((await api('gates', 'ingest', { ...attempt, id: 'no-approval' })).reason, /approval/);
  async function approved(id, tier = 'sandbox') {
    const approvalRef = 'approval-' + id;
    await api('approvals', 'operator', { ...attempt, id, reference: approvalRef });
    const event = { ...attempt, id, tier, approvalRef };
    return { event, gate: await api('gates', 'ingest', event) };
  }
  const first = await approved('allowed');
  assert.equal(first.gate.decision, 'allow');
  await api('gates', 'ingest', first.event, 409);
  assert.equal((await api('gates/allowed', 'ingest')).decision, 'allow');
  assert.equal((await api('events', 'ingest', { ...first.event, ...outcome() }, 201)).result, 'passed');

  t.mock.timers.tick(59_000);
  const expiring = await approved('expiring');
  assert.equal(Date.parse(expiring.gate.expires_at) - Date.now(), 1000);
  t.mock.timers.tick(1000);
  assert.equal((await api('events', 'ingest', { ...expiring.event, ...outcome() }, 201)).result, 'failed');
  const { incidents: [incident] } = await api('dashboard', 'operator');
  assert.equal(incident.status, 'open');
  assert.equal((await approved('held')).gate.reason, 'Active safety incident');
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'reviewed' }, 409);
  await api('incidents/contain', 'operator', { id: incident.id, note: 'Restored the validation job.' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'reviewed' }, 409);
  t.mock.timers.tick(1);
  await api('validations', 'verifier', { ...validation, evidence: 'retest-43' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Independent retest passed.' });
  assert.equal((await approved('resumed')).gate.decision, 'allow');

  await api('policies', 'operator', { ...policy, tier: 'limited' });
  await api('validations', 'verifier', validation, 409);
  await api('validations', 'verifier', { ...validation, version: 2 });
  assert.match((await approved('limited-incomplete', 'limited')).gate.reason, /safety/);
  await api('validations', 'verifier', { ...validation, version: 2, check: 'safety' });
  assert.equal((await approved('limited-ready', 'limited')).gate.decision, 'allow');
  await api('validations', 'verifier', { ...validation, version: 2, check: 'safety', verdict: 'fail' });
  assert.equal((await approved('limited-held', 'limited')).gate.reason, 'Active safety incident');
});
