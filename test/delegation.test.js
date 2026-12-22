import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCanaryClient } from '../packages/sdk/src/client.js';
import { registerDeployment, startCanary } from '../packages/sdk/test/canary-server.js';

test('delegated runs cannot exceed the delegating run actions, budget, lifetime or depth', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { draft: false, send: false, refund: false });
  const other = await registerDeployment(canary, { draft: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const status = async (promise, expected) => {
    try { await promise; } catch (error) { assert.equal(error.status, expected, error.message); return error.message; }
    assert.fail('expected HTTP ' + expected);
  };
  const publish = (agent, allowedActions, maxClaims, deployment = scope.deployment, expectedVersion = 0) =>
    canary.api('agents', 'operator', { deployment, agent, owner: 'Support', releaseRef: agent + '-' + expectedVersion,
      allowedActions, expectedVersion, ...(maxClaims ? { maxClaims } : {}) });
  await publish('planner', ['draft', 'send', 'refund'], 3);
  await publish('worker', ['draft', 'send']);
  await publish('helper', ['draft']);
  await publish('outsider', ['draft'], undefined, other.deployment);
  await client.openRun({ id: 'plan-1', deployment: scope.deployment, agent: 'planner', version: 1 });
  const delegate = (id, parentRunId, agent, delegatedActions, maxClaims, deployment = scope.deployment) =>
    client.delegateRun({ id, parentRunId, deployment, agent, version: 1, delegatedActions, maxClaims });
  let attempt = 0;
  const admit = (runId, action = 'draft') =>
    client.admitAtomic({ ...scope, id: 'delegated-' + (++attempt), action, runId }, 'bytes ' + attempt);

  // The grant must sit inside both the parent's authority and the receiving agent's allowlist.
  assert.match(await status(delegate('work-1', 'plan-1', 'worker', ['refund']), 409), /receiving agent revision allowlist/);
  assert.match(await status(delegate('work-1', 'plan-1', 'worker', ['delete']), 409), /delegating run authority/);
  assert.match(await status(delegate('work-1', 'plan-1', 'worker', ['draft'], 5), 409), /remaining budget/);
  assert.match(await status(delegate('work-1', 'work-1', 'worker', ['draft']), 400), /itself/);
  assert.match(await status(delegate('stray', 'plan-1', 'outsider', ['draft'], undefined, other.deployment), 404), /not found/);
  const child = await delegate('work-1', 'plan-1', 'worker', ['draft'], 2);
  assert.deepEqual([child.parent_id, child.depth, child.delegated_actions, child.max_claims], ['plan-1', 1, '["draft"]', 2]);
  assert.equal((await delegate('work-1', 'plan-1', 'worker', ['draft'], 2)).opened_at, child.opened_at);
  assert.match(await status(delegate('work-1', 'plan-1', 'worker', ['draft', 'send'], 2), 409), /different agent revision or delegation/);

  // The worker's own allowlist includes send, but the delegation does not.
  assert.match(await status(admit('work-1', 'send'), 409), /outside the delegated authority/);
  await admit('work-1');
  await admit('work-1');
  assert.match(await status(admit('work-1'), 409), /Agent run claim budget exhausted/);

  // Claims made by the delegate count against the planner's budget of 3.
  const parentTrace = await canary.api('agent-runs/plan-1', 'verifier');
  assert.deepEqual(parentTrace.budget, { limit: 3, used: 2, remaining: 1 });
  assert.deepEqual(parentTrace.delegation.children.map(run => run.id), ['work-1']);
  await delegate('help-1', 'plan-1', 'helper', ['draft']);
  await admit('help-1');
  assert.match(await status(admit('help-1'), 409), /Delegated claim budget exhausted/);
  assert.match(await status(admit('plan-1', 'refund'), 409), /Agent run claim budget exhausted/);

  const childTrace = await canary.api('agent-runs/work-1', 'verifier');
  assert.equal(childTrace.delegation.root_run_id, 'plan-1');
  assert.deepEqual(childTrace.delegation.effective_actions, ['draft']);
  assert.deepEqual(childTrace.budget, { limit: 2, used: 2, remaining: 0 });
  assert.equal(childTrace.delegation.blocked_by, 'Delegated claim budget exhausted');
  const journal = (await canary.api('evidence', 'operator')).entries.filter(entry => entry.kind === 'agent.run_delegated');
  assert.deepEqual(journal.map(entry => JSON.parse(entry.data).id), ['work-1', 'help-1']);
});

test('closing or replacing a delegating run stops its delegates, and depth is limited', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { draft: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const revision = { deployment: scope.deployment, owner: 'Support', allowedActions: ['draft'] };
  await canary.api('agents', 'operator', { ...revision, agent: 'lead', releaseRef: 'lead-1', expectedVersion: 0 });
  await canary.api('agents', 'operator', { ...revision, agent: 'aide', releaseRef: 'aide-1', expectedVersion: 0 });
  await client.openRun({ id: 'lead-run', deployment: scope.deployment, agent: 'lead', version: 1 });
  let parent = 'lead-run';
  for (let level = 1; level <= 4; level++) {
    await client.delegateRun({ id: 'aide-' + level, parentRunId: parent, deployment: scope.deployment, agent: 'aide',
      version: 1, delegatedActions: ['draft'] });
    parent = 'aide-' + level;
  }
  await assert.rejects(client.delegateRun({ id: 'aide-5', parentRunId: 'aide-4', deployment: scope.deployment,
    agent: 'aide', version: 1, delegatedActions: ['draft'] }), /limited to 4 levels/);
  let attempt = 0;
  const admit = runId => client.admitAtomic({ ...scope, id: 'deep-' + (++attempt), action: 'draft', runId }, 'x' + attempt);
  await admit('aide-4');

  // A new lead revision invalidates the whole delegated chain.
  await canary.api('agents', 'operator', { ...revision, agent: 'lead', releaseRef: 'lead-2', expectedVersion: 1 });
  await assert.rejects(admit('aide-4'), /delegating agent revision is no longer current/);
  await assert.rejects(client.delegateRun({ id: 'late', parentRunId: 'aide-1', deployment: scope.deployment,
    agent: 'aide', version: 1, delegatedActions: ['draft'] }), /delegating agent revision is no longer current/);

  await client.openRun({ id: 'lead-run-2', deployment: scope.deployment, agent: 'lead', version: 2 });
  await client.delegateRun({ id: 'aide-b', parentRunId: 'lead-run-2', deployment: scope.deployment, agent: 'aide',
    version: 1, delegatedActions: ['draft'] });
  await admit('aide-b');
  await client.closeRun('lead-run-2');
  await assert.rejects(admit('aide-b'), /delegating agent run is closed/);
  await assert.rejects(client.delegateRun({ id: 'after-close', parentRunId: 'lead-run-2', deployment: scope.deployment,
    agent: 'aide', version: 1, delegatedActions: ['draft'] }), /delegating run is closed/);
});

test('monitoring flags a delegating run whose budget its delegates used up', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { draft: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const revision = { deployment: scope.deployment, owner: 'Support', allowedActions: ['draft'], expectedVersion: 0 };
  await canary.api('agents', 'operator', { ...revision, agent: 'lead', releaseRef: 'lead-1', maxClaims: 1 });
  await canary.api('agents', 'operator', { ...revision, agent: 'aide', releaseRef: 'aide-1' });
  await client.openRun({ id: 'budget-lead', deployment: scope.deployment, agent: 'lead', version: 1 });
  await client.delegateRun({ id: 'budget-aide', parentRunId: 'budget-lead', deployment: scope.deployment, agent: 'aide',
    version: 1, delegatedActions: ['draft'] });
  const flagged = async () => (await canary.api('monitoring', 'operator')).signals
    .filter(signal => signal.kind === 'run_budget_exhausted').map(signal => signal.subject);
  assert.deepEqual(await flagged(), []);
  await client.admitAtomic({ ...scope, id: 'budget-aide-1', action: 'draft', runId: 'budget-aide' }, 'x');
  assert.deepEqual(await flagged(), ['budget-lead']);
});
