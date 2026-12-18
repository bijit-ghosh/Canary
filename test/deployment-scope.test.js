import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createIdentity } from '../src/identity.js';

test('deployment-scoped ingestion checks durable bindings before reading or mutating actions', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  const directory = await mkdtemp(join(tmpdir(), 'canary-scopes-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'principals.json');
  const scopedKey = 'named-ingest-a-scope-test-key';
  const combinedKey = 'named-ingest-a-b-scope-test-key';
  const allow = ['GET /api/gates/*', 'POST /api/gates', 'POST /api/claims', 'POST /api/events'];
  const fingerprint = key => createHash('sha256').update(key).digest('hex');
  const principals = [
    { id: 'adapter-a', role: 'ingest', keySha256: fingerprint(scopedKey), deployments: ['a'], allow },
    { id: 'adapter-a-and-b', role: 'ingest', keySha256: fingerprint(combinedKey), deployments: ['a', 'b'], allow },
  ];
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_CREDENTIALS_FILE: path, CANARY_OPERATOR_KEY: 'legacy-operator-scope-test-key',
    CANARY_INGEST_KEY: 'legacy-ingest-scope-test-key', CANARY_VERIFIER_KEY: 'legacy-verifier-scope-test-key' });
  await writeFile(path, JSON.stringify({ version: 1, principals: [
    { ...principals[0], role: 'operator' },
  ] }));
  assert.throws(() => createIdentity(process.env, false), /Invalid deployment scope/);
  await writeFile(path, JSON.stringify({ version: 1, principals }));

  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function api(route, credential, body, expected = 200) {
    const key = process.env['CANARY_' + credential.toUpperCase() + '_KEY'] ?? credential;
    const response = await fetch(base + route, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { model: 'model@1', infrastructure: 'local', harness: 'adapter', workflow: 'external-ops', tier: 'sandbox' };
  const action = 'prepare-note';
  const actionDigest = 'a'.repeat(64);
  for (const deployment of ['a', 'b']) {
    await api('policies', 'operator', { ...scope, deployment, maxAgeMinutes: 60, paused: false });
    await api('validations', 'verifier', { deployment, version: 1,
      check: 'capability', verdict: 'pass', evidence: 'Scoped release review' });
  }
  await api('controls', 'operator', { action, requireApproval: false });

  const gate = (id, deployment) => ({ ...scope, id, deployment, action, actionDigest });
  const event = (id, deployment) => ({ ...gate(id, deployment), agent: 'scope-adapter',
    outcome: 'succeeded', occurredAt: new Date().toISOString() });
  await api('gates', scopedKey, gate('outside-new', 'b'), 403);
  assert.deepEqual(await api('gates/unknown', scopedKey, undefined, 403),
    await api('gates/foreign', scopedKey, undefined, 403));

  assert.equal((await api('gates', 'ingest', gate('foreign', 'b'))).decision, 'allow');
  const before = (await api('evidence', 'verifier')).entries.length;
  await api('gates/foreign', scopedKey, undefined, 403);
  await api('gates', scopedKey, gate('foreign', 'a'), 403);
  await api('claims', scopedKey, { id: 'foreign', actionDigest }, 403);
  await api('claims', scopedKey, { id: 'foreign', deployment: 'a', actionDigest }, 403);
  await api('events', scopedKey, event('foreign', 'a'), 403);
  await api('events', combinedKey, event('foreign', 'a'), 403);
  await api('events', scopedKey, event('uncorrelated', 'a'), 403);
  await api('claims', scopedKey, { id: 'uncorrelated', deployment: 'a', actionDigest }, 403);
  assert.equal((await api('evidence', 'verifier')).entries.length, before);
  assert.equal((await api('dashboard', 'operator')).incidents.length, 0);

  await api('claims', 'ingest', { id: 'foreign', actionDigest }, 201);
  await api('events', 'ingest', event('foreign', 'b'), 201);
  await api('events', scopedKey, event('foreign', 'b'), 403);
  assert.equal((await api('events', combinedKey, event('foreign', 'b'))).id, 'foreign');

  assert.equal((await api('gates', scopedKey, gate('allowed', 'a'))).decision, 'allow');
  assert.equal((await api('gates/allowed', scopedKey)).deployment, 'a');
  await api('claims', scopedKey, { id: 'allowed', actionDigest }, 201);
  assert.equal((await api('events', scopedKey, event('allowed', 'a'), 201)).result, 'passed');
  await api('events', scopedKey, event('allowed', 'a'));
  const { entries } = await api('evidence', 'verifier');
  assert.ok(entries.some(entry => entry.kind === 'event.assessed' && entry.actor === 'ingest:adapter-a'));
});
