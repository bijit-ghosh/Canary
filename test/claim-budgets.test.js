import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('rolling budgets survive run and agent revision changes and serialize final claims', async t => {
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

  async function request(route, role, body) {
    const response = await fetch(base + route, {
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET',
      body: body && JSON.stringify(body),
    });
    return { status: response.status, data: await response.json() };
  }

  async function api(route, role, body, expected = 200) {
    const result = await request(route, role, body);
    assert.equal(result.status, expected, JSON.stringify(result.data));
    return result.data;
  }

  const scope = { deployment: 'payments', model: 'example@1', infrastructure: 'private', harness: 'adapter',
    workflow: 'payments', tier: 'sandbox' };
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('controls', 'operator', { action: 'refund', requireApproval: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1, check: 'capability',
    verdict: 'pass', evidence: 'Sandbox tested.' });

  const agent = { deployment: scope.deployment, owner: 'Payments', releaseRef: 'initial', allowedActions: ['refund'] };
  for (const name of ['agent-a', 'agent-b']) await api('agents', 'operator', { ...agent, agent: name, expectedVersion: 0 });
  for (const [id, name] of [['run-a1', 'agent-a'], ['run-a2', 'agent-a'], ['run-b', 'agent-b']]) {
    await api('agent-runs', 'ingest', { id, deployment: scope.deployment, agent: name, version: 1 });
  }

  const deploymentBudget = { deployment: scope.deployment, expectedVersion: 0, limit: 3, windowSeconds: 2 };
  const agentBudget = { ...deploymentBudget, agent: 'agent-a', limit: 1, windowSeconds: 1 };
  await api('claim-budgets', 'verifier', deploymentBudget, 403);
  await api('claim-budgets', 'ingest', null, 403);
  await api('claim-budgets', 'operator', { ...agentBudget, agent: 'unknown' }, 404);
  await api('claim-budgets', 'operator', deploymentBudget);
  await api('claim-budgets', 'operator', agentBudget);
  await api('claim-budgets', 'operator', deploymentBudget, 409);

  const action = (id, runId) => ({ ...scope, id, runId, action: 'refund', actionDigest: 'a'.repeat(64) });
  const a1 = action('a-one', 'run-a1');
  const a2 = action('a-two', 'run-a2');
  for (const attempt of [a1, a2]) assert.equal((await api('gates', 'ingest', attempt)).decision, 'allow');
  const concurrent = await Promise.all([a1, a2].map(attempt => request('claims', 'ingest', attempt)));
  assert.deepEqual(concurrent.map(result => result.status).sort(), [201, 409]);
  assert.equal(concurrent.find(result => result.status === 409).data.reason, 'Agent rolling claim budget exhausted');

  await api('agent-runs/close', 'ingest', { id: 'run-a1' });
  await api('agents', 'operator', { ...agent, agent: 'agent-a', releaseRef: 'next', expectedVersion: 1 });
  await api('agent-runs', 'ingest', { id: 'run-a3', deployment: scope.deployment, agent: 'agent-a', version: 2 });
  assert.equal((await api('gates', 'ingest', action('updated-agent', 'run-a3'))).reason,
    'Agent rolling claim budget exhausted');
  for (const id of ['b-one', 'b-two']) {
    const attempt = action(id, 'run-b');
    assert.equal((await api('gates', 'ingest', attempt)).decision, 'allow');
    await api('claims', 'ingest', attempt, 201);
  }
  assert.equal((await api('gates', 'ingest', action('b-three', 'run-b'))).reason,
    'Deployment rolling claim budget exhausted');
  const budgets = async () => (await api('claim-budgets', 'verifier')).budgets;
  assert.deepEqual((await budgets()).map(row => [row.agent, row.used, row.remaining]), [[null, 3, 0], ['agent-a', 1, 0]]);

  t.mock.timers.tick(1000);
  assert.deepEqual((await budgets()).map(row => [row.used, row.remaining]), [[3, 0], [0, 1]]);
  assert.equal((await api('gates', 'ingest', action('still-full', 'run-a3'))).reason,
    'Deployment rolling claim budget exhausted');
  t.mock.timers.tick(1000);
  assert.equal((await api('gates', 'ingest', action('window-ended', 'run-a3'))).decision, 'allow');

  const disabled = await api('claim-budgets', 'operator', { ...deploymentBudget, expectedVersion: 1, limit: null });
  assert.equal(disabled.claim_limit, null);
  assert.equal((await budgets())[0].remaining, null);
  const evidence = await api('evidence', 'verifier');
  assert.equal(evidence.entries.filter(entry => entry.kind === 'claim_budget.published').length, 3);
});
