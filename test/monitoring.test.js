import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('monitoring prioritizes evidence gaps and clears overdue alerts after outcome delivery', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  async function api(path, role, body, status = 200) {
    const response = await fetch('http://127.0.0.1:' + server.address().port + '/api/' + path, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const data = await response.json();
    assert.equal(response.status, status, JSON.stringify(data));
    return data;
  }
  const initial = await api('monitoring', 'operator');
  assert.ok(initial.signals.some(signal => signal.kind === 'incident_hold'));
  assert.ok(initial.signals.some(signal => signal.kind === 'compliance'));
  await api('monitoring', 'ingest', null, 403);

  const attempt = { id: 'monitor-attempt', deployment: 'support-demo', model: 'Example model',
    infrastructure: 'Example cloud', harness: 'Support automation', workflow: 'Customer support',
    tier: 'sandbox', action: 'classify_ticket', actionDigest: 'a'.repeat(64) };
  assert.equal((await api('gates', 'ingest', attempt)).decision, 'allow');
  const claim = await api('claims', 'ingest', attempt, 201);
  const event = { ...attempt, agent: 'Support agent', outcome: 'succeeded', occurredAt: new Date().toISOString() };
  t.mock.timers.tick(Date.parse(claim.expires_at) - Date.now() + 299_999);
  assert.ok(!(await api('monitoring', 'verifier')).signals.some(signal => signal.kind === 'outcome_overdue'));
  t.mock.timers.tick(1);
  const alert = (await api('monitoring', 'verifier')).signals.find(signal => signal.kind === 'outcome_overdue');
  assert.equal(alert.deployment, 'support-demo');
  assert.equal((await api('dashboard', 'operator')).monitoring.signals.find(signal => signal.id === alert.id).severity, 'high');
  await api('events', 'ingest', event, 201);
  assert.ok(!(await api('monitoring', 'operator')).signals.some(signal => signal.id === alert.id));
});
