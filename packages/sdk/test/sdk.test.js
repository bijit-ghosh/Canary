import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { canonicalJson, CanaryBlockedError, createCanaryClient, createGovernedTools, digestAction,
  OutcomeDeliveryError } from '../src/index.js';
import { journal, registerDeployment, startCanary } from './canary-server.js';

const vectors = JSON.parse(await readFile(new URL('canonical-vectors.json', import.meta.url), 'utf8'));

test('canonical JSON matches the shared vectors and rejects inexact values', () => {
  for (const { input, expected } of vectors.valid) assert.equal(canonicalJson(input), expected);
  for (const text of vectors.invalid) assert.throws(() => canonicalJson(JSON.parse(text)), TypeError, text);
  for (const value of [{ a: undefined }, { f() {} }, { n: 1n }, new Date(0), { m: new Map() }]) {
    assert.throws(() => canonicalJson(value), TypeError);
  }
  const cycle = {};
  cycle.self = cycle;
  assert.throws(() => canonicalJson(cycle), /cycle/);
});

test('governed tools run only admitted calls, with input parsed from the admitted bytes', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { lookup_order: false, issue_credit: true });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const calls = [];
  const governed = createGovernedTools({ client, scope, agent: 'sdk-agent', tools: {
    lookup_order: { description: 'Look up an order', inputSchema: { type: 'object' },
      run: (input, context) => { calls.push({ input, context }); return { status: 'shipped', order: input.order }; } },
    issue_credit: { run: () => { throw new Error('must not run without approval'); } },
    flaky: { run: () => { throw new Error('downstream timeout'); } },
  } });

  assert.deepEqual(governed.list().map(tool => tool.name), ['lookup_order', 'issue_credit', 'flaky']);

  const result = await governed.execute('lookup_order', { order: 'A-1', note: { b: 2, a: 1 } }, { id: 'sdk-lookup-1' });
  assert.deepEqual(result, { status: 'shipped', order: 'A-1' });
  assert.deepEqual(calls[0].input, { note: { a: 1, b: 2 }, order: 'A-1' });
  assert.equal(calls[0].context.idempotencyKey, 'sdk-lookup-1');

  const gate = await fetch(canary.baseUrl + '/api/gates/sdk-lookup-1', { headers: { Authorization: 'Bearer demo-ingest' } })
    .then(response => response.json());
  assert.equal(JSON.stringify(gate).includes(digestAction(canonicalJson({ order: 'A-1', note: { a: 1, b: 2 } }))), true);

  // A replayed attempt ID cannot claim again, and nothing runs.
  await assert.rejects(governed.execute('lookup_order', { order: 'A-1', note: { a: 1, b: 2 } }, { id: 'sdk-lookup-1' }),
    error => error instanceof CanaryBlockedError && error.tool === 'lookup_order');
  assert.equal(calls.length, 1);

  // An approval-controlled action without approval is blocked before dispatch.
  await assert.rejects(governed.execute('issue_credit', { amount: 5 }), CanaryBlockedError);

  // A control that is not registered is blocked, and so is input that has no exact JSON form.
  await assert.rejects(governed.execute('flaky', {}), CanaryBlockedError);
  await assert.rejects(governed.execute('lookup_order', { amount: Infinity }), CanaryBlockedError);
  await assert.rejects(governed.execute('not_a_tool', {}), CanaryBlockedError);
  assert.equal(calls.length, 1);
});

test('a tool failure after dispatch is reported as failed and rethrown, not treated as a block', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { send_note: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const delivered = [];
  const governed = createGovernedTools({ client, scope, agent: 'sdk-agent',
    deliverOutcome: event => { delivered.push(event); return client.report(event); },
    tools: { send_note: { run: () => { throw new Error('downstream timeout'); } } } });
  await assert.rejects(governed.execute('send_note', { text: 'hi' }),
    error => !(error instanceof CanaryBlockedError) && error.message === 'downstream timeout');
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].outcome, 'failed');
});

test('an outcome that cannot be delivered surfaces OutcomeDeliveryError after the tool ran', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { send_note: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  let ran = 0;
  const governed = createGovernedTools({ client, scope, agent: 'sdk-agent',
    deliverOutcome: () => { throw new Error('collector offline'); },
    tools: { send_note: { run: () => { ran++; return 'sent'; } } } });
  await assert.rejects(governed.execute('send_note', { text: 'hi' }), OutcomeDeliveryError);
  assert.equal(ran, 1);
});

test('an unreachable Canary blocks the call and nothing runs', async () => {
  const client = createCanaryClient({ baseUrl: 'http://127.0.0.1:9', key: 'demo-ingest', timeoutMs: 1000 });
  const scope = { deployment: 'offline', model: 'm', infrastructure: 'i', harness: 'h', workflow: 'w', tier: 'sandbox' };
  let ran = false;
  const governed = createGovernedTools({ client, scope, agent: 'a', tools: { act: { run: () => { ran = true; } } } });
  await assert.rejects(governed.execute('act', {}), CanaryBlockedError);
  assert.equal(ran, false);
});

test('toolset configuration is validated', () => {
  const client = { admit() {}, report() {} };
  const scope = { deployment: 'd', model: 'm', infrastructure: 'i', harness: 'h', workflow: 'w', tier: 'sandbox' };
  assert.throws(() => createGovernedTools({ client, scope, agent: 'a', tools: {} }), TypeError);
  assert.throws(() => createGovernedTools({ client, scope, agent: 'a', tools: { 'bad name': { run() {} } } }), TypeError);
  assert.throws(() => createGovernedTools({ client, scope, agent: 'a', tools: { ok: {} } }), TypeError);
  assert.throws(() => createGovernedTools({ client, scope: { ...scope, tier: 'prod' }, agent: 'a', tools: { ok: { run() {} } } }), TypeError);
});
