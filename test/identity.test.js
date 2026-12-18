import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { verifyEvidence } from '../src/evidence.js';
import { createIdentity } from '../src/identity.js';

const fingerprint = key => createHash('sha256').update(key).digest('hex');

test('named principals limit routes and add identity to the existing journal format', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  const directory = await mkdtemp(join(tmpdir(), 'canary-identity-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'principals.json');
  const operator = 'named-operator-test-key-abcdef';
  const ingest = 'named-ingestion-test-key-abcdef';
  const verifier = 'legacy-verifier-test-key-abcdef';
  const audit = 'named-auditor-test-key-abcdef';
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const principals = [
    { id: 'controls-owner', role: 'operator', keySha256: fingerprint(operator), expiresAt,
      allow: ['GET /api/dashboard', 'POST /api/controls', 'POST /api/validations'] },
    { id: 'payment-reporter', role: 'ingest', keySha256: fingerprint(ingest),
      allow: ['GET /api/gates/*'] },
    { id: 'review-export', role: 'auditor', keySha256: fingerprint(audit),
      allow: ['GET /api/evidence'] },
  ];
  await writeFile(path, JSON.stringify({ version: 1, principals }));
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_CREDENTIALS_FILE: path, CANARY_OPERATOR_KEY: '', CANARY_INGEST_KEY: '',
    CANARY_VERIFIER_KEY: verifier, CANARY_AUDITOR_KEY: '' });
  assert.throws(() => createIdentity({ ...process.env, CANARY_OPERATOR_KEY: operator }, false),
    /distinct key/);
  assert.throws(() => createIdentity({ ...process.env, CANARY_VERIFIER_KEY: '' }, false),
    /active Canary credential/);

  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;

  async function request(route, key, body, expected = 200) {
    const response = await fetch(base + route, {
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
      method: body === undefined ? 'GET' : 'POST', body: JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  await request('/api/dashboard', operator);
  await request('/api/dashboard', verifier);
  await request('/api/dashboard', audit, undefined, 403);
  await request('/api/policies', operator, {}, 403);
  await request('/api/validations', operator, {}, 403);
  await request('/api/gates/test', ingest, undefined, 404);
  await request('/api/gates/test/other', ingest, undefined, 403);
  await request('/api/gates/', ingest, undefined, 403);
  await request('/api/controls', operator, { action: 'release-payment', requireApproval: true });

  const evidence = await request('/api/evidence', audit);
  assert.equal(verifyEvidence(evidence).entries, 1);
  assert.equal(evidence.entries[0].actor, 'operator:controls-owner');
  assert.equal(evidence.entries[0].kind, 'control.configured');
  assert.ok(!JSON.stringify(evidence).includes(operator));

  t.mock.timers.tick(60_000);
  await request('/api/dashboard', operator, undefined, 401);
  await request('/api/dashboard', verifier);
});
