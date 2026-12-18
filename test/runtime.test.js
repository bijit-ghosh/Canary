import assert from 'node:assert/strict';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { createGovernedRuntime, OutcomeDeliveryError } from '../src/runtime.js';

const scope = { deployment: 'agent-sandbox', model: 'model@1', infrastructure: 'local',
  harness: 'adapter', workflow: 'support', tier: 'sandbox' };
const validClaim = bytes => ({ actionDigest: digestAction(bytes), expiresAt: new Date(Date.now() + 2000).toISOString() });

test('governed runtime enforces allowlist, immutable input, and claim deadline', async () => {
  let dispatched = 0;
  const original = Buffer.from('plan');
  const events = [];
  const runtime = createGovernedRuntime({
    scope, agent: 'support-agent', allowedActions: ['draft'], maxActionBytes: 5,
    client: {
      async admit(attempt, bytes) {
        assert.equal(attempt.deployment, scope.deployment);
        original.write('edit');
        return attempt.id === 'expired' ? { ...validClaim(bytes), expiresAt: new Date(0).toISOString() }
          : validClaim(bytes);
      },
      async report(event) { events.push(event); },
    },
    dispatch({ actionBytes, idempotencyKey }) {
      dispatched += 1;
      assert.equal(actionBytes.toString(), 'plan');
      assert.equal(idempotencyKey, 'allowed');
      return 'drafted';
    },
  });
  await assert.rejects(() => runtime.execute({ id: 'forbidden', action: 'delete', actionBytes: original }), /allowlist/);
  await assert.rejects(() => runtime.execute({ id: 'oversize', action: 'draft', actionBytes: '123456' }), /byte limit/);
  await assert.rejects(() => runtime.execute({ id: 'expired', action: 'draft', actionBytes: 'plan' }), /deadline/);
  original.write('plan');
  assert.equal(await runtime.execute({ id: 'allowed', action: 'draft', actionBytes: original }), 'drafted');
  assert.equal(dispatched, 1);
  assert.equal(events[0].actionDigest, digestAction('plan'));
  assert.equal(events[0].outcome, 'succeeded');
  assert.ok(Object.isFrozen(events[0]));
});

test('outcome delivery failure retains the original outcome for retry without dispatch', async () => {
  let invoked = 0;
  const executionError = new Error('Tool failed');
  const delivered = [];
  const runtime = createGovernedRuntime({
    scope, agent: 'support-agent', allowedActions: ['draft'],
    client: { async admit(_attempt, bytes) { return validClaim(bytes); } },
    dispatch() { invoked += 1; throw executionError; },
    deliverOutcome(event) { delivered.push(event); throw new Error('Queue offline'); },
  });
  await assert.rejects(() => runtime.execute({ id: 'failure', action: 'draft', actionBytes: 'plan' }), error => {
    assert.ok(error instanceof OutcomeDeliveryError);
    assert.equal(error.outcome, delivered[0]);
    assert.equal(error.outcome.outcome, 'failed');
    assert.equal(error.executionError, executionError);
    return true;
  });
  assert.equal(invoked, 1);
});
