import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('revocation blocks gates and claims for a reserved action without rewriting historical evidence', async t => {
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
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    return { status: response.status, result: await response.json() };
  }

  async function api(route, role, body, expected = 200) {
    const { status, result } = await request(route, role, body);
    assert.equal(status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'refunds', model: 'sample@1', infrastructure: 'cloud',
    harness: 'refund-adapter', workflow: 'payments', tier: 'sandbox' };
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('controls', 'operator', { action: 'refund', requireApproval: true });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'Capability review passed' });

  async function approve(id) {
    const action = { ...scope, id, action: 'refund', actionDigest: 'a'.repeat(64) };
    const reference = 'review-' + id;
    await api('approvals', 'operator', { ...action, reference });
    return { ...action, approvalRef: reference };
  }

  await api('approvals/revoke', 'operator', { id: 'absent', note: 'Withdrawn' }, 404);
  const pending = await approve('pending-claim');
  assert.equal((await api('gates', 'ingest', pending)).decision, 'allow');
  const revocation = { id: pending.id, note: 'Payment details changed.' };
  await api('approvals/revoke', 'verifier', revocation, 403);
  const first = await api('approvals/revoke', 'operator', revocation);
  assert.equal(first.event_id, pending.id);
  assert.deepEqual(await api('approvals/revoke', 'operator', revocation), first);
  await api('approvals/revoke', 'operator', { ...revocation, note: 'Different note' }, 409);
  assert.equal((await api('gates/' + pending.id, 'ingest')).decision, 'allow');
  assert.equal((await api('claims', 'ingest', pending, 409)).reason, 'Action approval was revoked');

  const future = await approve('before-gate');
  await api('approvals/revoke', 'operator', { id: future.id, note: 'Withdrawn before gate' });
  await api('controls', 'operator', { action: 'refund', requireApproval: false });
  assert.equal((await api('gates', 'ingest', { ...future, approvalRef: undefined })).reason, 'Action approval was revoked');
  // The attempt is held, and monitoring raises it so someone finds out why a revoked approval is still in use.
  const attempt = (await api('monitoring', 'operator')).signals.find(signal => signal.kind === 'revoked_approval_use');
  assert.equal(attempt.deployment, 'refunds');
  assert.equal(attempt.severity, 'high');
  assert.match(attempt.detail, /^1 attempt\(s\) in the last 24 hours to act on a revoked approval/);

  const completed = await approve('completed');
  await api('gates', 'ingest', completed);
  await api('claims', 'ingest', completed, 201);
  await api('approvals/revoke', 'operator', { id: completed.id, note: 'Too late' }, 409);
  const outcome = { ...completed, agent: 'refund-adapter', outcome: 'succeeded', occurredAt: new Date().toISOString() };
  assert.equal((await api('events', 'ingest', outcome, 201)).result, 'passed');
  await api('approvals/revoke', 'operator', { id: completed.id, note: 'Too late after outcome' }, 409);

  const racing = await approve('racing');
  await api('gates', 'ingest', racing);
  const [claim, revoke] = await Promise.all([
    request('claims', 'ingest', racing),
    request('approvals/revoke', 'operator', { id: racing.id, note: 'Concurrent withdrawal' }),
  ]);
  if (claim.status === 201) assert.equal(revoke.status, 409);
  else {
    assert.equal(revoke.status, 200);
    assert.equal(claim.status, 409);
    assert.equal(claim.result.reason, 'Action approval was revoked');
  }

  const { entries } = await api('evidence', 'verifier');
  const audit = entries.filter(entry => entry.kind === 'approval.revoked')
    .map(entry => ({ actor: entry.actor, ...JSON.parse(entry.data) }));
  assert.equal(audit.filter(entry => entry.event_id === pending.id).length, 1);
  assert.equal(audit.find(entry => entry.event_id === pending.id).actor, 'operator');
  assert.ok(audit.some(entry => entry.event_id === future.id));
  assert.ok(!audit.some(entry => entry.event_id === completed.id));
});
