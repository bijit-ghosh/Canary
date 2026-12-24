import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { verifyEvidence } from '../src/evidence.js';

const fingerprint = key => createHash('sha256').update(key).digest('hex');

test('control changes need a second named operator; containment stays immediate', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  const directory = await mkdtemp(join(tmpdir(), 'canary-changes-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const keys = { alice: 'alice-operator-test-key-abcdef', bob: 'bob-operator-test-key-abcdefgh',
    legacy: 'shared-legacy-operator-key-abcdef', verifier: 'verifier-test-key-abcdefghijk',
    auditor: 'auditor-test-key-abcdefghijklm', ingest: 'ingest-test-key-abcdefghijklmn' };
  const all = ['GET /api/*', 'POST /api/*', 'POST /api/*/*'];
  const principals = [
    { id: 'alice', role: 'operator', keySha256: fingerprint(keys.alice), allow: all },
    { id: 'bob', role: 'operator', keySha256: fingerprint(keys.bob), allow: all },
    { id: 'agents', role: 'ingest', keySha256: fingerprint(keys.ingest), allow: all },
    { id: 'checker', role: 'verifier', keySha256: fingerprint(keys.verifier), allow: all },
    { id: 'review', role: 'auditor', keySha256: fingerprint(keys.auditor), allow: ['GET /api/changes', 'GET /api/evidence'] },
  ];
  const path = join(directory, 'principals.json');
  await writeFile(path, JSON.stringify({ version: 1, principals }));
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_CREDENTIALS_FILE: path, CANARY_OPERATOR_KEY: keys.legacy, CANARY_INGEST_KEY: '', CANARY_VERIFIER_KEY: '',
    CANARY_AUDITOR_KEY: '', CANARY_CONTROL_CHANGES: 'two-person', CANARY_CONTROL_CHANGE_TTL_MINUTES: '60' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  async function api(route, who, body, status = 200) {
    const response = await fetch(base + route, { method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
      headers: { Authorization: 'Bearer ' + keys[who], 'Content-Type': 'application/json' } });
    const result = await response.json();
    assert.equal(response.status, status, route + ' ' + JSON.stringify(result));
    if (status === 403) assert.doesNotMatch(result.error ?? '', /not scoped for the route/);
    return result;
  }
  const scope = { deployment: 'payments', model: 'model@1', infrastructure: 'local', harness: 'test', workflow: 'pay', tier: 'sandbox' };
  const policy = paused => ({ ...scope, maxAgeMinutes: 60, paused });

  // A policy change is held, not applied.
  const proposed = await api('policies', 'alice', policy(false), 202);
  assert.equal(proposed.change.state, 'pending');
  assert.equal(proposed.change.proposed_by, 'alice');
  assert.equal(proposed.change.route, '/api/policies');
  assert.equal(Date.parse(proposed.change.expires_at) - Date.parse(proposed.change.proposed_at), 3_600_000);
  await api('validations', 'verifier', { deployment: 'payments', version: 1, check: 'capability', verdict: 'pass', evidence: 'x' }, 404);

  // The proposer cannot approve their own change, and a shared unnamed key is nobody in particular.
  await api('changes/decide', 'alice', { id: proposed.change.id, decision: 'approve' }, 403);
  await api('changes/decide', 'legacy', { id: proposed.change.id, decision: 'approve' }, 403);
  await api('policies', 'legacy', policy(false), 403);
  await api('changes/decide', 'bob', { id: proposed.change.id, decision: 'maybe' }, 400);

  // A second person approves: the stored request is applied exactly as proposed.
  const applied = await api('changes/decide', 'bob', { id: proposed.change.id, decision: 'approve', note: 'Checked the tier' });
  assert.equal(applied.change.state, 'applied');
  assert.equal(applied.change.decided_by, 'bob');
  assert.equal(applied.result.version, 1);
  await api('validations', 'verifier', { deployment: 'payments', version: 1, check: 'capability', verdict: 'pass', evidence: 'x' });
  await api('changes/decide', 'bob', { id: proposed.change.id, decision: 'approve' }, 409);

  // A waiting change shows up in monitoring.
  const waiting = await api('controls', 'alice', { action: 'refund', requireApproval: true }, 202);
  assert.ok((await api('monitoring', 'verifier')).signals.some(signal => signal.kind === 'control_change_pending'));
  await api('changes/decide', 'bob', { id: waiting.change.id, decision: 'approve' });

  // A rejected change never applies.
  const loosen = await api('controls', 'bob', { action: 'pay', requireApproval: false }, 202);
  const rejected = await api('changes/decide', 'alice', { id: loosen.change.id, decision: 'reject', note: 'Payments keep approval' });
  assert.equal(rejected.change.state, 'rejected');
  assert.equal((await api('dashboard', 'alice')).controls.some(control => control.action === 'pay'), false);

  // Containment is never held: one person can declare an emergency hold at once.
  const hold = await api('incidents/hold', 'alice', { deployment: 'payments', requestId: 'hold-1', reason: 'Suspicious payments', evidence: 'alert' });
  assert.equal(hold.status, 'open');

  // Unapproved changes expire.
  const stale = await api('intent/rules', 'alice', { action: 'pay', purposes: ['invoice'] }, 202);
  t.mock.timers.tick(3_600_000);
  await api('changes/decide', 'bob', { id: stale.change.id, decision: 'approve' }, 409);

  // Auditors can read the change log; the journal names both people and still verifies.
  const listed = await api('changes', 'auditor');
  assert.equal(listed.mode, 'two-person');
  assert.deepEqual(listed.changes.map(change => change.state).sort(), ['applied', 'applied', 'expired', 'rejected']);
  const evidence = await api('evidence', 'auditor');
  const kinds = evidence.entries.map(entry => entry.kind);
  for (const kind of ['change.proposed', 'change.applied', 'change.rejected', 'change.expired']) assert.ok(kinds.includes(kind), kind);
  const appliedEntry = evidence.entries.find(entry => entry.kind === 'change.applied');
  assert.equal(appliedEntry.actor, 'operator:bob');
  assert.equal(JSON.parse(appliedEntry.data).proposed_by, 'alice');
  assert.equal(verifyEvidence(evidence).entries, evidence.entries.length);
});
