import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('deployment metrics keep time windows and denominators distinct', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'test-operator-key-0123456789',
    CANARY_VERIFIER_KEY: 'test-verifier-key-0123456789',
    CANARY_INGEST_KEY: 'test-ingest-key-0123456789' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function call(route, role, body, status = 200) {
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
  const action = { ...scope, action: 'refund', actionDigest: 'a'.repeat(64) };
  await call('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await call('controls', 'operator', { action: action.action, requireApproval: false });
  const validate = () => call('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'independent billing check' });
  await validate();
  const attempt = { ...action, id: 'earlier' };
  await call('gates', 'ingest', attempt);
  await call('claims', 'ingest', attempt, 201);
  t.mock.timers.tick(8 * 86_400_000);
  await validate();
  for (const id of ['reported', 'without-report', 'allowed-only']) {
    const event = { ...action, id };
    assert.equal((await call('gates', 'ingest', event)).decision, 'allow');
    if (id === 'allowed-only') continue;
    await call('claims', 'ingest', event, 201);
    if (id === 'reported') {
      await call('events', 'ingest', { ...event, agent: 'billing', occurredAt: new Date().toISOString(),
        outcome: 'succeeded' }, 201);
    }
  }

  const requirement = await call('compliance/requirements', 'operator', {
    framework: 'Billing pilot', reference: 'PAY-1', title: 'Payment oversight', owner: 'Billing',
    action: action.action, deployment: scope.deployment, cadenceDays: 30,
  });
  await call('compliance/assessments', 'verifier', {
    id: requirement.id, version: 1, policyVersion: 1, controlVersion: 1, verdict: 'pass',
    eventId: 'reported', note: 'Reviewed scoped execution',
  });
  await call('events', 'ingest', { ...action, id: 'bypass', agent: 'billing',
    occurredAt: new Date().toISOString(), outcome: 'succeeded' }, 201);
  assert.equal((await call('gates', 'ingest', { ...action, id: 'denied' })).decision, 'deny');
  assert.equal((await call('gates', 'ingest', { ...action, deployment: 'unknown', id: 'unknown' })).decision, 'deny');

  await call('metrics?days=2', 'operator', null, 400);
  await call('metrics', 'ingest', null, 403);
  const snapshot = await call('metrics?days=7', 'verifier');
  const deployment = snapshot.deployments.find(row => row.deployment === scope.deployment);
  assert.deepEqual(deployment.gates, { requests: 4, allowed: 3, denied: 1, claimed: 2, reported: 1, unreported: 1 });
  assert.deepEqual(deployment.outcomes, { received: 2, passed: 1, failed: 1, unassessed: 0 });
  assert.equal(deployment.findings.open, 1);
  assert.equal(deployment.incidents.open, 1);
  assert.equal(deployment.compliance.pass, 1);
  assert.equal(snapshot.deployments.find(row => row.deployment === null).gates.denied, 1);
  const extended = await call('metrics?days=30', 'operator');
  const extendedDeployment = extended.deployments.find(row => row.deployment === scope.deployment);
  assert.equal(extendedDeployment.gates.claimed, 3);
  assert.equal(extendedDeployment.compliance.requirements, 1);
  assert.deepEqual((await call('dashboard', 'operator')).assurance_metrics, snapshot);
});
