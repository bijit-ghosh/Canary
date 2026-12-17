import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { genesisHash, journalHash, verifyEvidence } from '../src/evidence.js';

function exportWith(...values) {
  let previous = genesisHash;
  return { format: 1, entries: values.map((data, index) => {
    const entry = { seq: index + 1, at: '2026-12-17T00:00:00.000Z', actor: 'operator',
      kind: 'control.configured', data: JSON.stringify(data), previous_hash: previous };
    previous = journalHash(entry);
    return { ...entry, hash: previous };
  }) };
}

test('verifies exported chains and distinguishes checkpoint coverage from later entries', () => {
  const first = exportWith({ action: 'refund' });
  const anchor = verifyEvidence(first).checkpoint;
  const extended = exportWith({ action: 'refund' }, { action: 'email' });
  assert.equal(verifyEvidence(extended, anchor).trustedThrough, 1);
  assert.equal(verifyEvidence(extended, anchor).checkpoint.seq, 2);
  assert.equal(verifyEvidence(exportWith()).checkpoint, null);

  const changed = structuredClone(extended);
  changed.entries[1].data = '{}';
  assert.throws(() => verifyEvidence(changed, anchor), /Entry hash mismatch at entry 2/);
  assert.throws(() => verifyEvidence({ ...extended, entries: extended.entries.slice(1) }), /sequence/);
  assert.throws(() => verifyEvidence({ ...extended, entries: extended.entries.toReversed() }), /sequence/);
  const terminal = verifyEvidence(extended).checkpoint;
  assert.throws(() => verifyEvidence(first, terminal), /ends before/);
  const rewritten = exportWith({ action: 'delete' }, { action: 'email' });
  assert.equal(verifyEvidence(rewritten).trustedThrough, null);
  assert.throws(() => verifyEvidence(rewritten, anchor), /Trusted checkpoint mismatch/);
  assert.throws(() => verifyEvidence(first, { format: 1, seq: 0, hash: genesisHash }), /positive sequence/);
});

test('offline command writes a fresh checkpoint and fails on an anchored truncation', t => {
  const folder = mkdtempSync(join(tmpdir(), 'canary-evidence-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const full = join(folder, 'full.json');
  const short = join(folder, 'short.json');
  const checkpoint = join(folder, 'checkpoint.json');
  writeFileSync(full, JSON.stringify(exportWith('a', 'b')));
  writeFileSync(short, JSON.stringify(exportWith('a')));
  const cli = (...args) => spawnSync(process.execPath,
    [new URL('../scripts/verify-evidence.js', import.meta.url).pathname, ...args], { encoding: 'utf8' });

  const created = cli(full, '--write-checkpoint', checkpoint);
  assert.equal(created.status, 0, created.stderr);
  assert.equal(JSON.parse(created.stdout).trustedThrough, null);
  assert.equal(JSON.parse(readFileSync(checkpoint, 'utf8')).seq, 2);
  assert.equal(JSON.parse(cli(full, '--checkpoint', checkpoint).stdout).trustedThrough, 2);
  const rejected = cli(short, '--checkpoint', checkpoint);
  assert.equal(rejected.status, 1);
  assert.match(rejected.stderr, /ends before/);
  assert.equal(cli(full, '--write-checkpoint', checkpoint).status, 1);
});
