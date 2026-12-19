import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';

test('human review is role-separated, risk-tiered and expires before dispatch', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  async function api(route, role, data, status = 200) {
    const response = await fetch(base + route, {
      method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }
  const scope = { deployment: 'human-review', model: 'model@1', infrastructure: 'local',
    harness: 'test', workflow: 'draft', tier: 'sandbox' };
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'fixture' });
  await api('controls', 'operator', { action: 'draft', requireApproval: true, reviewTier: 'critical' });
  const request = id => ({ id, deployment: scope.deployment, action: 'draft', actionJson: '{"value":1}',
    blastRadius: 'One record', rollbackPlan: 'Remove draft' });
  const send = id => api('approval-requests', 'ingest', request(id));
  const decision = (id, state, role = 'operator', status = 200) =>
    api('approval-requests/decide', role, { id, decision: state, note: 'Reviewed' }, status);
  const attempt = (id, approvalRef) => ({ ...scope, id, action: 'draft',
    actionDigest: digestAction(request(id).actionJson), approvalRef });

  const expires = await send('expires');
  assert.equal(Date.parse(expires.expires_at) - Date.now(), 300_000);
  assert.equal((await send('expires')).expires_at, expires.expires_at);
  await decision('expires', 'approved', 'ingest', 403);
  await api('approvals', 'operator', { ...attempt('expires'), reference: 'manual' }, 409);
  const approved = await decision('expires', 'approved');
  t.mock.timers.tick(299_999);
  const gate = await api('gates', 'ingest', attempt('expires', approved.approval_ref));
  assert.equal(gate.expires_at, expires.expires_at);
  t.mock.timers.tick(1);
  await api('claims', 'ingest', attempt('expires', approved.approval_ref), 409);
  assert.equal((await api('approval-requests/expires', 'ingest')).state, 'expired');

  await send('denied');
  await decision('denied', 'denied');
  await api('admissions', 'ingest', attempt('denied'), 409);
  await decision('denied', 'approved', 'operator', 409);

  await send('changed');
  await api('controls', 'operator', { action: 'draft', requireApproval: true, reviewTier: 'high' });
  await decision('changed', 'approved', 'operator', 409);
  assert.equal(Date.parse((await send('high')).expires_at) - Date.now(), 900_000);
});
