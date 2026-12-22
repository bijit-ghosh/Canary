import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { storageEnv } from './storage.js';

async function start(t, database) {
  const runner = `import { once } from 'node:events'; import { server } from './src/server.js';
    if (!server.listening) await once(server, 'listening'); console.log(server.address().port);`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', runner], {
    cwd: new URL('../', import.meta.url),
    env: { ...process.env, CANARY_DEMO: '1', ...storageEnv(t, database), HOST: '127.0.0.1', PORT: '0', CANARY_CREDENTIALS_FILE: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stderr.setEncoding('utf8').on('data', part => { log += part; });
  const port = await Promise.race([
    once(child.stdout, 'data').then(([data]) => Number(String(data).trim())),
    once(child, 'exit').then(() => { throw new Error(log || 'Canary exited before listening'); }),
  ]);
  const call = async (route, role, data) => {
    const response = await fetch('http://127.0.0.1:' + port + '/api/' + route, {
      method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data), signal: AbortSignal.timeout(10_000),
    });
    return { status: response.status, body: await response.json() };
  };
  return { call, async stop() {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const exit = once(child, 'exit');
    child.kill();
    await exit;
  } };
}

test('two processes sharing one database never issue two claims or two gates for one attempt', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-race-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const database = join(directory, 'shared.sqlite');
  const first = await start(t, database);
  t.after(() => first.stop());
  const second = await start(t, database);
  t.after(() => second.stop());
  const scope = { deployment: 'race', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const attempt = id => ({ ...scope, id, action: 'act', actionDigest: digestAction(id) });
  assert.equal((await first.call('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false })).status, 200);
  assert.equal((await first.call('controls', 'operator', { action: 'act', requireApproval: false })).status, 200);
  assert.equal((await second.call('validations', 'verifier', { deployment: 'race', version: 1, check: 'capability',
    verdict: 'pass', evidence: 'f' })).status, 200);

  for (let round = 0; round < 5; round += 1) {
    const id = 'claim-race-' + round;
    assert.equal((await first.call('gates', 'ingest', attempt(id))).body.decision, 'allow');
    const results = await Promise.all(Array.from({ length: 16 }, (_, index) =>
      (index % 2 ? first : second).call('claims', 'ingest', attempt(id))));
    assert.equal(results.filter(result => result.status === 201).length, 1, JSON.stringify(results.map(result => result.status)));
    assert.ok(results.filter(result => result.status !== 201).every(result => result.status === 409));
  }
  for (let round = 0; round < 5; round += 1) {
    const id = 'admission-race-' + round;
    const results = await Promise.all(Array.from({ length: 16 }, (_, index) =>
      (index % 2 ? first : second).call('admissions', 'ingest', attempt(id))));
    assert.equal(results.filter(result => result.status === 201).length, 1);
  }
  const evidence = await first.call('evidence', 'verifier');
  const claimed = evidence.body.entries.filter(entry => entry.kind === 'execution.claimed').length;
  assert.equal(claimed, 10, 'the journal written by both processes records exactly one claim per attempt');
});

test('replay, digest swap, scope smuggling, unclaimed reports and restart replays are refused', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-adversarial-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const database = join(directory, 'shared.sqlite');
  const first = await start(t, database);
  t.after(() => first.stop());
  const scope = { deployment: 'adv', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const attempt = (id, extra = {}) => ({ ...scope, id, action: 'act', actionDigest: digestAction(id), ...extra });
  await first.call('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await first.call('controls', 'operator', { action: 'act', requireApproval: false });
  await first.call('validations', 'verifier', { deployment: 'adv', version: 1, check: 'capability', verdict: 'pass', evidence: 'f' });

  // Reusing an attempt ID for a new gate, or swapping bytes after the gate, is refused.
  await first.call('gates', 'ingest', attempt('a-1'));
  assert.equal((await first.call('gates', 'ingest', attempt('a-1'))).status, 409);
  assert.equal((await first.call('claims', 'ingest', attempt('a-1', { actionDigest: digestAction('evil') }))).body.reason,
    'Action digest does not match the gate');
  // Scope fields are bound to the gate; a different tier or deployment cannot be smuggled into a gate.
  assert.equal((await first.call('gates', 'ingest', attempt('a-2', { tier: 'production' }))).body.reason,
    'Requested tier is outside the active policy');
  assert.equal((await first.call('gates', 'ingest', attempt('a-3', { model: 'other@2' }))).body.reason, 'Deployment scope mismatch');

  // A claim after its outcome was reported, or a report without a claim, is refused or flagged.
  assert.equal((await first.call('claims', 'ingest', attempt('a-1'))).status, 201);
  const report = await first.call('events', 'ingest', { ...attempt('a-1'), agent: 'agent', outcome: 'succeeded',
    occurredAt: new Date().toISOString() });
  assert.equal(report.body.result, 'passed');
  assert.equal((await first.call('claims', 'ingest', attempt('a-1'))).status, 409);
  const unclaimed = await first.call('events', 'ingest', { ...attempt('never-gated'), agent: 'agent', outcome: 'succeeded',
    occurredAt: new Date().toISOString() });
  assert.equal(unclaimed.body.reason, 'Missing required execution claim');
  assert.equal(unclaimed.body.result, 'failed', 'an unclaimed execution opens a finding');

  // A process restart does not reset single-use state.
  await first.stop();
  const restarted = await start(t, database);
  t.after(() => restarted.stop());
  assert.equal((await restarted.call('claims', 'ingest', attempt('a-1'))).body.reason, 'Execution authorization already claimed');

  // Oversized and malformed requests fail before any state change.
  const big = await restarted.call('gates', 'ingest', attempt('big', { action: 'x'.repeat(20_000) }));
  assert.equal(big.status, 413);
  assert.equal((await restarted.call('gates', 'ingest', attempt('bad', { actionDigest: 'ABC' }))).status, 400);
});
