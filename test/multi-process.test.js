import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { startCluster } from '../scripts/cluster.js';
import { verifyEvidence } from '../src/evidence.js';

const digest = value => createHash('sha256').update(value).digest('hex');

test('several processes on one database issue one claim per attempt and keep one journal chain', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-cluster-'));
  const cluster = await startCluster({ processes: 3, databasePath: join(directory, 'canary.sqlite') });
  t.after(async () => { await cluster.stop(); await rm(directory, { recursive: true, force: true }); });
  const call = async (url, route, role, body) => {
    const response = await fetch(url + '/api/' + route, { method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, data: await response.json() };
  };
  const scope = { deployment: 'cluster', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const setup = [await call(cluster.urls[0], 'policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false }),
    await call(cluster.urls[1], 'controls', 'operator', { action: 'act', requireApproval: false }),
    await call(cluster.urls[2], 'validations', 'verifier',
      { deployment: 'cluster', version: 1, check: 'capability', verdict: 'pass', evidence: 'cluster' })];
  assert.ok(setup.every(result => result.status < 300), JSON.stringify(setup));

  // Every process races to admit the same 40 attempts.
  const attempts = Array.from({ length: 40 }, (_, index) => 'race-' + index);
  const results = await Promise.all(attempts.flatMap(id => cluster.urls.map(url =>
    call(url, 'admissions', 'ingest', { ...scope, id, action: 'act', actionDigest: digest(id) }))));
  for (const id of attempts) {
    const mine = results.filter((result, index) => attempts[Math.floor(index / cluster.urls.length)] === id);
    assert.equal(mine.filter(result => result.status === 201).length, 1, id + ' was claimed more than once');
    assert.ok(mine.every(result => result.status === 201 || result.status === 409), JSON.stringify(mine) + '\n' + cluster.logs());
  }
  // All processes publish the same receipt key, created once.
  const kids = await Promise.all(cluster.urls.map(async url => (await (await fetch(url + '/api/receipts/keys')).json()).keys[0].kid));
  assert.equal(new Set(kids).size, 1);
  // Each process exports the same journal, and its hash chain verifies.
  const exports = await Promise.all(cluster.urls.map(url => call(url, 'evidence', 'operator')));
  assert.ok(exports.every(result => result.status === 200), JSON.stringify(exports.map(result => [result.status, result.data.error ?? Object.keys(result.data)])));
  assert.equal(new Set(exports.map(result => JSON.stringify(result.data))).size, 1);
  const checkpoint = (await call(cluster.urls[1], 'evidence/checkpoint', 'operator')).data;
  const verification = verifyEvidence(exports[0].data, checkpoint);
  assert.equal(verification.trustedThrough, exports[0].data.entries.length);
  const claimed = exports[0].data.entries.filter(entry => entry.kind === 'execution.claimed')
    .map(entry => (typeof entry.data === 'string' ? JSON.parse(entry.data) : entry.data).event_id).sort();
  assert.deepEqual(claimed, [...attempts].sort());
});

test('SIGTERM drains a process cleanly and another process keeps serving the same database', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-drain-'));
  const databasePath = join(directory, 'canary.sqlite');
  const cluster = await startCluster({ processes: 2, databasePath });
  t.after(async () => { await cluster.stop(); await rm(directory, { recursive: true, force: true }); });
  const [first, second] = cluster.urls;
  assert.deepEqual(await (await fetch(first + '/readyz')).json(), { status: 'ready' });
  const [child] = cluster.children;
  child.removeAllListeners('exit');
  const exited = new Promise(resolve => child.once('exit', (code, signal) => resolve({ code, signal })));
  child.kill('SIGTERM');
  assert.deepEqual(await exited, { code: 0, signal: null });
  await assert.rejects(fetch(first + '/readyz'));
  assert.deepEqual(await (await fetch(second + '/readyz')).json(), { status: 'ready' });
  const exported = await (await fetch(second + '/api/evidence', { headers: { Authorization: 'Bearer demo-operator' } })).json();
  assert.ok(verifyEvidence(exported).entries > 0);
});
