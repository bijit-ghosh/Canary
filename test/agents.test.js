import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { createCanaryClient } from '../src/client.js';
import { createGovernedRuntime } from '../src/runtime.js';

test('agent revisions and run traces govern tool calls and preserve late outcomes', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const baseUrl = 'http://127.0.0.1:' + server.address().port;
  async function api(path, role, body, status = 200) {
    const response = await fetch(baseUrl + '/api/' + path, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'traced', workflow: 'support', model: 'sample@1',
    infrastructure: 'local', harness: 'test', tier: 'sandbox' };
  await api('policies', 'operator', { ...scope, paused: false, maxAgeMinutes: 60 });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'evaluation' });
  for (const action of ['draft', 'send']) await api('controls', 'operator', { action, requireApproval: false });
  const revision = { deployment: scope.deployment, agent: 'assistant', owner: 'Support',
    releaseRef: 'release-1', allowedActions: ['draft'], expectedVersion: 0 };
  await api('agents', 'operator', revision);
  await api('agents', 'verifier', revision, 403);
  await api('agents', 'operator', { ...revision, releaseRef: 'conflict' }, 409);
  const client = createCanaryClient({ baseUrl, key: 'demo-ingest' });
  await client.openRun({ id: 'run-1', deployment: scope.deployment, agent: 'assistant', version: 1 });
  const gate = (id, overrides = {}) => api('gates', 'ingest', { ...scope, id, action: 'draft',
    actionDigest: 'a'.repeat(64), ...overrides });
  assert.match((await gate('no-run')).reason, /open agent run/);
  assert.match((await gate('forbidden', { runId: 'run-1', action: 'send' })).reason, /allowlist/);

  let event;
  const runtime = createGovernedRuntime({ client, scope, agent: 'assistant', allowedActions: ['draft'],
    dispatch: ({ actionBytes }) => actionBytes.toString(), deliverOutcome(payload) { event = payload; } });
  assert.equal(await runtime.execute({ id: 'traced-action', action: 'draft', actionBytes: 'hello', runId: 'run-1' }), 'hello');
  assert.equal((await gate('unclaimed', { runId: 'run-1' })).decision, 'allow');
  await api('agents', 'operator', { ...revision, releaseRef: 'release-2', expectedVersion: 1 });
  await api('claims', 'ingest', { id: 'unclaimed', actionDigest: 'a'.repeat(64) }, 409);
  await client.closeRun('run-1');
  await api('events', 'ingest', { ...event, agent: 'unrelated' }, 409);
  assert.equal((await client.report(event)).result, 'passed');

  const trace = await api('agent-runs/run-1', 'verifier');
  assert.equal(trace.revision.release_ref, 'release-1');
  assert.ok(trace.run.closed_at);
  assert.deepEqual(trace.actions.map(action => action.event_id), ['forbidden', 'traced-action', 'unclaimed']);
  assert.equal(trace.actions[1].result, 'passed');
  assert.ok(trace.actions[1].claimed_at);
  assert.equal(trace.next_cursor, null);
  await api('agent-runs/run-1', 'ingest', null, 403);

  await api('agents', 'operator', { ...revision, releaseRef: 'release-3', expectedVersion: 2, maxClaims: 0 }, 400);
  await api('agents', 'operator', { ...revision, releaseRef: 'release-3', expectedVersion: 2, maxClaims: 1 });
  await client.openRun({ id: 'limited-run', deployment: scope.deployment, agent: 'assistant', version: 3 });
  for (const id of ['budget-a', 'budget-b']) {
    assert.equal((await gate(id, { runId: 'limited-run' })).decision, 'allow');
  }
  const claim = id => fetch(baseUrl + '/api/claims', {
    method: 'POST', headers: { Authorization: 'Bearer demo-ingest', 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, actionDigest: 'a'.repeat(64) }),
  });
  const racing = await Promise.all(['budget-a', 'budget-b'].map(claim));
  assert.deepEqual(racing.map(response => response.status).sort(), [201, 409]);
  const denied = racing.find(response => response.status === 409);
  assert.match((await denied.json()).reason, /budget exhausted/);
  assert.match((await gate('budget-c', { runId: 'limited-run' })).reason, /budget exhausted/);
  await assert.rejects(() => client.admitAtomic({ ...scope, id: 'atomic-budget-c', action: 'draft',
    runId: 'limited-run' }, 'request bytes'), /budget exhausted/);
  assert.deepEqual((await api('agent-runs/limited-run', 'verifier')).budget, { limit: 1, used: 1, remaining: 0 });
  const monitoring = async () => (await api('monitoring', 'operator')).signals;
  assert.ok((await monitoring()).some(signal => signal.kind === 'run_budget_exhausted' && signal.subject === 'limited-run'));
  await client.closeRun('limited-run');
  assert.ok(!(await monitoring()).some(signal => signal.kind === 'run_budget_exhausted' && signal.subject === 'limited-run'));

});
