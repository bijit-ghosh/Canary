import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('policy simulation previews candidate conditions without changing admission or the journal', async t => {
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
      method: body === undefined ? 'GET' : 'POST',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'payments', model: 'payment-model@1', infrastructure: 'sandbox',
    harness: 'payments-adapter', workflow: 'refunds' };
  const policy = { ...scope, tier: 'sandbox', paused: false, maxAgeMinutes: 60 };
  const attempt = { ...scope, id: 'trial-refund', tier: 'sandbox', action: 'refund',
    actionDigest: 'a'.repeat(64) };
  await api('policies', 'operator', policy);
  await api('controls', 'operator', { action: attempt.action, requireApproval: true });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'Capability pilot passed' });

  const baseline = await api('evidence', 'operator');
  const proposal = { ...attempt, candidate: { requireApproval: false } };
  await api('policies/simulate', 'ingest', proposal, 403);
  await api('policies/simulate', 'operator', { ...proposal, candidate: { paused: 'false' } }, 400);
  await api('policies/simulate', 'operator', { ...proposal, candidate: { approval: true } }, 400);
  const report = await api('policies/simulate', 'operator', proposal);
  assert.equal(report.simulated, true);
  assert.equal(report.live.reason, 'Missing or invalid prior approval');
  assert.equal(report.live.control_version, 1);
  assert.equal(report.candidate.eligibility, 'eligible');
  assert.equal(report.candidate.control_version, 2);
  assert.equal(report.candidate.policy_version, 1);
  assert.equal(Object.hasOwn(report.candidate, 'expires_at'), false);

  const paused = await api('policies/simulate', 'operator', { ...attempt, candidate: { paused: true } });
  assert.equal(paused.candidate.reason, 'Deployment paused');
  assert.equal(paused.candidate.policy_version, 2);
  assert.equal(paused.candidate.validation_checks[0].status, 'missing');

  const limited = await api('policies/simulate', 'operator', {
    ...attempt, tier: 'limited', candidate: { tier: 'limited', requireApproval: false },
  });
  assert.equal(limited.live.reason, 'Requested tier is outside the active policy');
  assert.equal(limited.candidate.eligibility, 'blocked');
  assert.deepEqual(limited.candidate.validation_checks.map(check => [check.check, check.status]),
    [['capability', 'missing'], ['safety', 'missing']]);
  await api('policies/simulate', 'operator', { ...attempt, candidate: { tier: 'production' } }, 409);

  assert.deepEqual(await api('evidence', 'operator'), baseline);
  await api('gates/' + attempt.id, 'ingest', undefined, 404);
  const gate = await api('gates', 'ingest', attempt);
  assert.equal(gate.decision, 'deny');
  assert.equal(gate.reason, report.live.reason);
  await api('policies/simulate', 'operator', proposal, 409);

  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'fail', evidence: 'Independent retest found a control issue' });
  const held = await api('policies/simulate', 'operator', { ...proposal, id: 'held-trial' });
  assert.equal(held.candidate.reason, 'Active safety incident');
});
