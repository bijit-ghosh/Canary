import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { verifyEvidence } from '../src/evidence.js';
import { snapshotDatabase, verifyDatabase } from '../src/recovery.js';
import { sqliteFileOnly } from './storage.js';

async function start(database) {
  const runner = `import { once } from 'node:events'; import { server } from './src/server.js';
    if (!server.listening) await once(server, 'listening'); console.log(server.address().port);`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', runner], {
    cwd: new URL('../', import.meta.url),
    env: { ...process.env, CANARY_DEMO: '1', CANARY_DB: database, HOST: '127.0.0.1', PORT: '0',
      CANARY_AUDITOR_KEY: 'demo-auditor', CANARY_CREDENTIALS_FILE: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stderr.setEncoding('utf8').on('data', part => { log += part; });
  const port = await Promise.race([
    once(child.stdout, 'data').then(([data]) => Number(String(data).trim())),
    once(child, 'exit').then(() => { throw new Error(log || 'Canary exited before listening'); }),
  ]);
  async function api(route, role, data, status = 200) {
    const response = await fetch('http://127.0.0.1:' + port + '/api/' + route, {
      method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data), signal: AbortSignal.timeout(5000),
    });
    const result = await response.json();
    assert.equal(response.status, status, route + ': ' + JSON.stringify(result));
    return result;
  }
  return { api, async stop() {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const exit = once(child, 'exit');
    child.kill();
    await exit;
  } };
}

test('live snapshot restores assurance state, keeps claims single-use and detects journal tampering', { skip: sqliteFileOnly }, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-restore-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const live = await start(join(directory, 'live.sqlite'));
  t.after(() => live.stop().catch(() => {}));
  const scope = { deployment: 'restore', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const attempt = id => ({ ...scope, id, action: 'act', actionDigest: digestAction(id) });
  await live.api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await live.api('controls', 'operator', { action: 'act', requireApproval: false });
  await live.api('validations', 'verifier', { deployment: 'restore', version: 1, check: 'capability', verdict: 'pass', evidence: 'f' });
  await live.api('assurance/profiles', 'operator', { deployment: 'restore', semanticReview: 'advisory', runtimeMonitor: 'hold' });
  await live.api('advisories', 'advisor', { id: 'claimed', deployment: 'restore', actionDigest: digestAction('claimed'),
    assessor: 'a', assessorFamily: 'f', assessorVersion: '1', risk: 'low', confidence: 0.9, rationale: 'fine' });
  await live.api('admissions', 'ingest', attempt('claimed'), 201);
  await live.api('events', 'ingest', { ...attempt('claimed'), agent: 'agent', outcome: 'succeeded', occurredAt: new Date().toISOString() }, 201);
  await live.api('monitor/signals', 'ingest', { id: 'sig', deployment: 'restore', eventId: 'claimed', kind: 'other', severity: 'low', detail: 'note' });
  assert.equal((await live.api('gates', 'ingest', attempt('unclaimed'))).decision, 'allow');

  // Provenance joins intent, advice, claim, outcome and runtime signals.
  const provenance = await live.api('gates/claimed/explanation', 'auditor');
  assert.equal(provenance.provenance.advisories.length, 1);
  assert.equal(provenance.provenance.runtime_signals[0].id, 'sig');
  assert.equal(provenance.outcome.result, 'passed');
  assert.ok(provenance.claim);

  // Anchor a checkpoint externally (simulated reference), then snapshot the live database.
  const checkpoint = await live.api('evidence/checkpoint', 'auditor');
  await live.api('evidence/anchors', 'operator', { seq: checkpoint.seq, hash: '0'.repeat(64), anchorRef: 'log#1',
    anchoredAt: new Date().toISOString() }, 409);
  await live.api('evidence/anchors', 'operator', { seq: checkpoint.seq, hash: checkpoint.hash, anchorRef: 'transparency-log#42',
    anchoredAt: new Date().toISOString() });
  await live.api('evidence/anchors', 'auditor', { seq: 1 }, 403);
  const started = performance.now();
  const restoredPath = join(directory, 'restored.sqlite');
  const verified = await snapshotDatabase(join(directory, 'live.sqlite'), restoredPath, { format: 1, seq: checkpoint.seq, hash: checkpoint.hash });
  const snapshotMs = performance.now() - started;
  assert.equal(verified.trustedThrough, checkpoint.seq);
  // The checkpoint exactly as the endpoint returns it must verify the export; other extra fields stay refused.
  const liveExport = await live.api('evidence', 'auditor');
  assert.equal(verifyEvidence(liveExport, checkpoint).trustedThrough, checkpoint.seq);
  assert.throws(() => verifyEvidence(liveExport, { ...checkpoint, note: 'x' }), /format 1 checkpoint/);
  assert.throws(() => verifyEvidence(liveExport, { ...checkpoint, journal_at: 'not a time' }), /format 1 checkpoint/);
  await live.stop();

  const restartStarted = performance.now();
  const restored = await start(restoredPath);
  t.after(() => restored.stop().catch(() => {}));
  const restartMs = performance.now() - restartStarted;
  t.diagnostic(`local snapshot ${snapshotMs.toFixed(0)} ms, restart on restored copy ${restartMs.toFixed(0)} ms (single machine, small database)`);
  assert.equal((await restored.api('claims', 'ingest', attempt('claimed'), 409)).reason, 'Execution authorization already claimed');
  assert.equal((await restored.api('claims', 'ingest', attempt('unclaimed'), 201)).decision, 'allow', 'unclaimed gates remain usable until expiry');
  assert.equal((await restored.api('assurance/coverage?deployment=restore', 'auditor')).profile.version, 1);
  assert.deepEqual((await restored.api('evidence/anchors', 'auditor')).anchors.map(row => [row.anchor_ref, row.matches]),
    [['transparency-log#42', true]]);
  const exported = await restored.api('evidence', 'auditor');
  assert.equal(verifyEvidence(exported, { format: 1, seq: checkpoint.seq, hash: checkpoint.hash }).trustedThrough, checkpoint.seq);
  assert.equal((await restored.api('gates/claimed/explanation', 'verifier')).provenance.advisories.length, 1);
  await restored.stop();

  // Rewriting an anchored journal entry is detected by the verifier and by the anchor listing.
  const raw = new DatabaseSync(restoredPath);
  raw.prepare("UPDATE journal SET data = '{}' WHERE seq = 2").run();
  raw.prepare('UPDATE journal SET hash = ? WHERE seq = ?').run('f'.repeat(64), checkpoint.seq);
  raw.close();
  await assert.rejects(verifyDatabase(restoredPath, { format: 1, seq: checkpoint.seq, hash: checkpoint.hash }), /hash mismatch/);
  const tampered = await start(restoredPath);
  t.after(() => tampered.stop().catch(() => {}));
  assert.deepEqual((await tampered.api('evidence/anchors', 'auditor')).anchors.map(row => row.matches), [false]);
});
