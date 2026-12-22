import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { sqliteFileOnly } from './storage.js';

test('recovery copies live WAL state, verifies journal checkpoints, and protects existing files', { skip: sqliteFileOnly }, async t => {
  const folder = mkdtempSync(join(tmpdir(), 'canary-recovery-'));
  const source = join(folder, 'live.sqlite');
  const snapshot = join(folder, 'snapshot.sqlite');
  const restored = join(folder, 'restored.sqlite');
  const checkpoint = join(folder, 'trusted.json');
  const compromised = join(folder, 'compromised.sqlite');
  const rejectedRestore = join(folder, 'rejected.sqlite');
  const cliPath = fileURLToPath(new URL('../scripts/database-recovery.js', import.meta.url));
  const cli = (...args) => spawnSync(process.execPath, [cliPath, ...args], { encoding: 'utf8' });

  Object.assign(process.env, {
    CANARY_DEMO: '1', CANARY_DB: source, HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'demo-operator', CANARY_VERIFIER_KEY: 'demo-verifier', CANARY_INGEST_KEY: 'demo-ingest',
    CANARY_AUDITOR_KEY: '',
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    rmSync(folder, { recursive: true, force: true });
  });
  assert.ok(existsSync(source + '-wal'), 'The fixture must exercise an open SQLite WAL.');
  const live = new DatabaseSync(source, { readOnly: true });
  const terminal = live.prepare('SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1').get();
  const policyCount = live.prepare('SELECT count(*) AS count FROM scaling_policies').get().count;
  live.close();
  assert.ok(terminal.seq > 0);
  assert.ok(policyCount > 0);
  writeFileSync(checkpoint, JSON.stringify({ format: 1, ...terminal }));

  const backup = cli('backup', source, snapshot, '--checkpoint', checkpoint);
  assert.equal(backup.status, 0, backup.stderr);
  assert.equal(JSON.parse(backup.stdout).trustedThrough, terminal.seq);
  assert.equal(existsSync(snapshot + '-wal'), false);
  const verification = cli('verify', snapshot);
  assert.equal(verification.status, 0, verification.stderr);
  assert.equal(JSON.parse(verification.stdout).trustedThrough, null);

  const missingCheckpoint = cli('restore', snapshot, restored);
  assert.match(missingCheckpoint.stderr, /requires an independently trusted/);
  assert.equal(existsSync(restored), false);
  const recovery = cli('restore', snapshot, restored, '--checkpoint', checkpoint);
  assert.equal(recovery.status, 0, recovery.stderr);
  assert.equal(JSON.parse(recovery.stdout).entries, terminal.seq);
  const restoredDb = new DatabaseSync(restored, { readOnly: true });
  assert.equal(restoredDb.prepare('SELECT count(*) AS count FROM scaling_policies').get().count, policyCount);
  restoredDb.close();

  const restoredBytes = readFileSync(restored);
  assert.match(cli('restore', snapshot, restored, '--checkpoint', checkpoint).stderr, /already exists/);
  assert.deepEqual(readFileSync(restored), restoredBytes);
  writeFileSync(rejectedRestore + '-wal', 'existing sidecar');
  assert.match(cli('backup', source, rejectedRestore).stderr, /already exists/);
  rmSync(rejectedRestore + '-wal');

  copyFileSync(snapshot, compromised);
  const changed = new DatabaseSync(compromised);
  changed.exec("UPDATE journal SET kind = 'tampered' WHERE seq = 1");
  changed.close();
  const rejected = cli('restore', compromised, rejectedRestore, '--checkpoint', checkpoint);
  assert.equal(rejected.status, 1);
  assert.match(rejected.stderr, /Entry hash mismatch/);
  assert.equal(existsSync(rejectedRestore), false);
});
