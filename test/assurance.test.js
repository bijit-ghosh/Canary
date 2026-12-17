import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';

test('assurance lifecycle and evidence chain', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', PORT: '0',
    HOST: '127.0.0.1', CANARY_INGEST_KEY: 'demo-ingest',
    CANARY_OPERATOR_KEY: 'demo-operator', CANARY_VERIFIER_KEY: 'demo-verifier' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  async function call(path, role, body, expected = 200) {
    const response = await fetch(base + '/api/' + path, {
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  assert.match(await (await fetch(base)).text(), /Autonomous action assurance/);
  await call('dashboard', 'invalid', null, 401);
  await call('dashboard', 'ingest', null, 403);

  const scope = { workflow: 'Payments', action: 'issue_refund' };
  const run = { ...scope, id: 'run-1', agent: 'Refund worker', model: 'Example',
    infrastructure: 'Cloud', harness: 'Scheduler', outcome: 'succeeded',
    occurredAt: new Date().toISOString(), approvalRef: 'untrusted-ref' };
  assert.equal((await call('events', 'ingest', run, 201)).result, 'failed');
  await call('events', 'ingest', run);
  await call('events', 'ingest', { ...run, outcome: 'failed' }, 409);
  await call('approvals', 'operator', { ...scope, id: run.id, reference: 'late' }, 409);
  assert.equal((await call('events', 'ingest', { ...run, id: 'unknown', action: 'unknown' }, 201))
    .result, 'unassessed');

  await call('remediate', 'operator', { id: run.id, owner: 'Ops', note: 'Added prior approval.' });
  await call('verify', 'operator', { id: run.id, note: 'Self review' }, 403);
  await call('verify', 'verifier', { id: run.id, decision: 'verify', retestId: 'unknown', note: 'Reviewed.' }, 409);
  await call('verify', 'verifier', { id: run.id, decision: 'reopen', note: 'Needs evidence.' });
  await call('remediate', 'operator', { id: run.id, owner: 'Ops', note: 'Prepared a retest.' });
  await call('approvals', 'operator', { ...scope, id: 'run-2', reference: 'ticket-42' });
  await setTimeout(10);
  const retest = { ...run, id: 'run-2', approvalRef: 'ticket-42', occurredAt: new Date().toISOString() };
  assert.equal((await call('events', 'ingest', retest, 201)).result, 'passed');
  const finding = await call('verify', 'verifier', {
    id: run.id, decision: 'verify', retestId: retest.id, note: 'Checked ticket and retest.',
  });
  assert.equal(finding.status, 'verified');
  assert.equal(finding.retest_id, retest.id);

  const { entries } = await call('evidence', 'verifier');
  let previous = '0'.repeat(64);
  for (const [index, { hash, ...entry }] of entries.entries()) {
    assert.equal(entry.seq, index + 1);
    assert.equal(entry.previous_hash, previous);
    assert.equal(hash, createHash('sha256').update(JSON.stringify(entry)).digest('hex'));
    previous = hash;
  }
  assert.equal(entries.filter(entry => JSON.parse(entry.data).id === run.id &&
    entry.kind === 'event.assessed').length, 1);
});
