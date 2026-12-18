import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { once } from 'node:events';
import { test } from 'node:test';

test('coverage reconciliation surfaces blind spots and regression review creates no gates', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  async function api(path, role, body, status = 200) {
    const response = await fetch(base + '/api/' + path, {
      method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer demo-' + role,
        'Content-Type': 'application/json' }, body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }
  const scope = { deployment: 'coverage-test', model: 'test@1', infrastructure: 'local', harness: 'test',
    workflow: 'support', tier: 'sandbox' };
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'synthetic validation' });
  await api('controls', 'operator', { action: 'draft', requireApproval: false });
  const action = { ...scope, action: 'draft', actionDigest: 'a'.repeat(64) };
  const observedAt = new Date().toISOString();
  for (const id of ['gate-only', 'claim-only', 'matched', 'mismatch']) {
    await api('gates', 'ingest', { ...action, id });
    if (['claim-only', 'matched'].includes(id)) {
      await api('claims', 'ingest', { ...action, id }, 201);
    }
  }
  const occurredAt = new Date().toISOString();
  await api('events', 'ingest', { ...action, id: 'matched', occurredAt,
    agent: 'synthetic', outcome: 'succeeded' }, 201);

  const observations = ['invisible', 'gate-only', 'claim-only', 'matched', 'mismatch'].map(id => ({
    ...action, id, occurredAt: id === 'matched' || id === 'claim-only' ? occurredAt : observedAt,
    ...(id === 'mismatch' ? { actionDigest: 'b'.repeat(64) } : {}),
  }));
  const before = await api('evidence', 'verifier');
  const review = await api('coverage/reconcile', 'verifier', { source: 'synthetic ledger', observations });
  assert.equal(review.matched, 1);
  assert.deepEqual(review.observations.map(item => item.status),
    ['gate_missing', 'claim_missing', 'outcome_missing', 'matched', 'gate_mismatch']);
  await api('coverage/reconcile', 'operator', { source: 'synthetic ledger', observations }, 403);
  const cases = [{ name: 'Approval removed from request', expected: 'blocked',
    request: { ...action, id: 'asserted-denial', candidate: { requireApproval: true } } },
  { name: 'Unexpected candidate allow', expected: 'blocked',
    request: { ...action, id: 'asserted-gap', candidate: { requireApproval: false } } }];
  const report = await api('policies/regressions', 'operator', { cases });
  assert.equal(report.passed, 1);
  assert.equal(report.results[1].candidate.eligibility, 'eligible');
  const dir = await mkdtemp(join(tmpdir(), 'canary-review-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = join(dir, 'cases.json');
  await writeFile(input, JSON.stringify({ cases }));
  const script = fileURLToPath(new URL('../scripts/assurance-review.js', import.meta.url));
  await assert.rejects(() => promisify(execFile)(process.execPath, [script, 'regressions', input],
    { env: { ...process.env, CANARY_URL: base, CANARY_OPERATOR_KEY: 'demo-operator' } }), error => {
    assert.equal(error.code, 2);
    assert.equal(JSON.parse(error.stdout).passed, 1);
    return true;
  });
  assert.deepEqual(await api('evidence', 'verifier'), before);
  await api('gates/asserted-denial', 'ingest', null, 404);
});
