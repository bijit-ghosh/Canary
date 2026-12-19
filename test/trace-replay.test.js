import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const command = fileURLToPath(new URL('../scripts/trace-replay.js', import.meta.url));
const fixture = fileURLToPath(new URL('../examples/trace-replay/regulated.json', import.meta.url));
const env = { ...process.env, CANARY_DB: '/ignored/production.sqlite',
  CANARY_CREDENTIALS_FILE: '/ignored/credentials.json', CANARY_VALIDATION_ATTESTATION: 'ignored',
  GITHUB_SHA: '7'.repeat(40) };

test('bounded anonymized traces use the actual policy regression API and yield stable evidence', async () => {
  const result = execFileSync(process.execPath, [command, fixture], { env, encoding: 'utf8' });
  const report = JSON.parse(result);
  assert.equal(report.total, 8);
  assert.equal(report.passed, 8);
  assert.equal(report.engine_revision, env.GITHUB_SHA);
  assert.equal(report.fixture_sha256, createHash('sha256').update(await readFile(fixture)).digest('hex'));
  const changed = report.results.find(row => row.trace === 'trace-002');
  assert.equal(changed.baseline.eligibility, 'eligible');
  assert.equal(changed.candidate.eligibility, 'blocked');
  assert.equal(execFileSync(process.execPath, [command, fixture], { env, encoding: 'utf8' }), result);
});

test('trace discrepancies and unsafe fixture fields fail with distinct exit statuses', async t => {
  const folder = await mkdtemp(join(tmpdir(), 'canary-trace-replay-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const target = join(folder, 'trace.json');
  const input = JSON.parse(await readFile(fixture, 'utf8'));
  input.traces[1].expected = 'eligible';
  await writeFile(target, JSON.stringify(input));
  const run = () => spawnSync(process.execPath, [command, target], { env, encoding: 'utf8' });
  const regression = run();
  assert.equal(regression.status, 2, regression.stderr);
  assert.equal(JSON.parse(regression.stdout).passed, 7);

  input.traces[1].observed.arguments = { raw: 'sensitive-observation' };
  await writeFile(target, JSON.stringify(input));
  const invalid = run();
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /synthetic observation states/);
  assert.doesNotMatch(invalid.stderr, /sensitive-observation/);

  await writeFile(target, 'f'.repeat(16_385));
  assert.match(run().stderr, /16 KiB/);
});
