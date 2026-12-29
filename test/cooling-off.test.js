import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { createCanaryClient } from '../packages/sdk/src/client.js';
import { verifyEvidence } from '../src/evidence.js';

test('an irreversible action waits out its cooling-off window, and a person can veto it in time', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-28T09:00:00.000Z') });
  Object.assign(process.env, {
    CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789',
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const baseUrl = 'http://127.0.0.1:' + server.address().port;
  async function api(route, role, body, expected = 200) {
    const response = await fetch(baseUrl + '/api/' + route, {
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET', body: body && JSON.stringify(body) });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }
  const minutes = n => t.mock.timers.tick(n * 60_000);
  const client = createCanaryClient({ baseUrl, key: process.env.CANARY_INGEST_KEY });
  const refused = async (promise, pattern) => {
    try { await promise; } catch (error) { assert.match(error.message, pattern); return; }
    assert.fail('expected a refusal matching ' + pattern);
  };

  const scope = { deployment: 'treasury', model: 'example@1', infrastructure: 'private', harness: 'adapter',
    workflow: 'payouts', tier: 'sandbox' };
  const policy = await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('validations', 'verifier', { deployment: 'treasury', version: policy.version, check: 'capability',
    verdict: 'pass', evidence: 'Payout agent review' });

  // Validation: a window is whole minutes up to a week; 0 or null clears it.
  await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false, coolingOffMinutes: -1 }, 400);
  await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false, coolingOffMinutes: 1.5 }, 400);
  await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false, coolingOffMinutes: 10_081 }, 400);
  let control = await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false, coolingOffMinutes: 15 });
  assert.equal(control.cooling_off_minutes, 15);
  await api('controls', 'operator', { action: 'lookup', requireApproval: false });

  // Admitted, then told to wait; retrying early does not restart or shorten the window.
  const attempt = { ...scope, id: 'wire-1', action: 'wire_transfer' };
  await refused(client.admitAtomic(attempt, 'pay 4000 to ACME'), /Cooling-off window: the action can be claimed from 2026-12-28T09:15:00.000Z/);
  minutes(10);
  await refused(client.claim('wire-1', 'pay 4000 to ACME'), /claimed from 2026-12-28T09:15:00.000Z/);
  let waiting = await api('cooling-off?deployment=treasury', 'verifier');
  assert.deepEqual(waiting.pending.map(item => [item.id, item.action, item.releaseAt]),
    [['wire-1', 'wire_transfer', '2026-12-28T09:15:00.000Z']]);
  let signals = (await api('monitoring', 'operator')).signals.filter(item => item.kind === 'action_cooling_off');
  assert.deepEqual(signals.map(item => [item.deployment, item.severity]), [['treasury', 'medium']]);

  // At release, exactly; different bytes cannot ride on the admitted action.
  minutes(5);
  await refused(client.claim('wire-1', 'pay 9000 to MALLORY'), /Action digest does not match the gate/);
  const claim = await client.claim('wire-1', 'pay 4000 to ACME');
  assert.ok(claim.expiresAt);
  await refused(client.claim('wire-1', 'pay 4000 to ACME'), /already claimed/);
  await api('vetoes', 'operator', { id: 'wire-1', note: 'Too late' }, 409);

  // A second payout is vetoed during its window and can never run.
  await refused(client.admitAtomic({ ...attempt, id: 'wire-2' }, 'pay 7000 to NEWVENDOR'), /Cooling-off window/);
  await api('vetoes', 'ingest', { id: 'wire-2', note: 'Agents cannot veto' }, 403);
  await api('vetoes', 'operator', { id: 'missing', note: 'No such action' }, 404);
  await api('vetoes', 'operator', { id: 'wire-2', note: '' }, 400);
  const veto = await api('vetoes', 'operator', { id: 'wire-2', note: 'Vendor not on the approved list' }, 201);
  assert.equal(veto.deployment, 'treasury');
  assert.deepEqual(await api('vetoes', 'operator', { id: 'wire-2', note: 'Vendor not on the approved list' }, 201), veto);
  await api('vetoes', 'operator', { id: 'wire-2', note: 'A different reason' }, 409);
  minutes(16);
  await refused(client.claim('wire-2', 'pay 7000 to NEWVENDOR'), /Vetoed by a person/);
  minutes(10);
  await refused(client.claim('wire-2', 'pay 7000 to NEWVENDOR'), /Vetoed by a person|Gate has expired/);
  waiting = await api('cooling-off?deployment=treasury', 'operator');
  assert.deepEqual(waiting.pending, []);
  signals = (await api('monitoring', 'operator')).signals.filter(item => item.kind === 'action_cooling_off');
  assert.deepEqual(signals, []);

  // A window that is never claimed lapses: five minutes after release the gate has expired.
  await refused(client.admitAtomic({ ...attempt, id: 'wire-5' }, 'pay 50 to ACME'), /Cooling-off window/);
  minutes(15 + 5);
  await refused(client.claim('wire-5', 'pay 50 to ACME'), /Gate has expired/);

  // An hour has passed: the validation is stale, so even a plain action is refused until it is renewed.
  await refused(client.admitAtomic({ ...attempt, id: 'look-0', action: 'lookup' }, 'balance'), /Fresh passing validation/);
  await api('validations', 'verifier', { deployment: 'treasury', version: policy.version, check: 'capability',
    verdict: 'pass', evidence: 'Payout agent review, renewed' });

  // Actions without a window are unaffected and cannot be vetoed this way.
  await client.admitAtomic({ ...attempt, id: 'look-1', action: 'lookup' }, 'balance');
  await api('vetoes', 'operator', { id: 'look-1', note: 'Not applicable' }, 409);

  // A window longer than the remaining validation freshness is refused at the gate, not left to expire.
  await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false, coolingOffMinutes: 90 });
  await refused(client.admitAtomic({ ...attempt, id: 'wire-3' }, 'pay 100 to ACME'), /cooling-off window outlasts the gate/);

  // Leaving coolingOffMinutes out keeps it; 0 clears it.
  control = await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false });
  assert.equal(control.cooling_off_minutes, 90);
  control = await api('controls', 'operator', { action: 'wire_transfer', requireApproval: false, coolingOffMinutes: 0 });
  assert.equal(control.cooling_off_minutes, null);
  await client.admitAtomic({ ...attempt, id: 'wire-4' }, 'pay 100 to ACME');

  // The journal records the veto and every denied claim, and still verifies.
  const evidence = await api('evidence', 'operator');
  assert.equal(verifyEvidence(evidence).entries, evidence.entries.length);
  const kinds = evidence.entries.map(entry => entry.kind);
  assert.equal(kinds.filter(kind => kind === 'action.vetoed').length, 1);
  assert.ok(kinds.filter(kind => kind === 'execution.claim_denied').length >= 5);
});
