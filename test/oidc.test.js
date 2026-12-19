import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createIdentity } from '../src/identity.js';
import { verifyEvidence } from '../src/evidence.js';

test('OIDC workload tokens use pinned keys, exact audience and subject, and local authorization scopes', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  const directory = await mkdtemp(join(tmpdir(), 'canary-oidc-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'principals.json');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const nextKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'workload-1', use: 'sig', alg: 'RS256' };
  const issuer = 'https://workload.example.test/issuer';
  const audience = 'https://canary.example.test';
  const subject = 'service:payment-adapter';
  const principal = { id: 'payment-adapter', role: 'ingest', oidc: { issuer, subject }, deployments: ['payments'],
    allow: ['POST /api/gates', 'GET /api/gates/*'] };
  const config = { version: 1, oidcIssuers: [{ issuer, audience, jwks: { keys: [jwk] } }], principals: [principal] };
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_CREDENTIALS_FILE: path, CANARY_OPERATOR_KEY: 'legacy-operator-oidc-test-key', CANARY_INGEST_KEY: '',
    CANARY_VERIFIER_KEY: 'legacy-verifier-oidc-test-key', CANARY_AUDITOR_KEY: '' });

  await writeFile(path, JSON.stringify({ ...config, principals: [principal, { ...principal, id: 'duplicate-subject' }] }));
  assert.throws(() => createIdentity(process.env, false), /unique subject/);
  await writeFile(path, JSON.stringify({ ...config, oidcIssuers: [{
    issuer, audience, jwks: { keys: [{ ...jwk, d: 'private-component' }] },
  }] }));
  assert.throws(() => createIdentity(process.env, false), /public keys/);
  await writeFile(path, JSON.stringify(config));

  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const seconds = Math.floor(Date.now() / 1000);
  const claims = { iss: issuer, aud: [audience], sub: subject, iat: seconds, exp: seconds + 120 };
  const header = { kid: jwk.kid, typ: 'at+jwt', alg: 'RS256' };
  function token(overrides = {}, headerOverrides = {}, signingKey = privateKey) {
    const signingInput = [JSON.stringify({ ...header, ...headerOverrides }), JSON.stringify({ ...claims, ...overrides })]
      .map(value => Buffer.from(value).toString('base64url')).join('.');
    return signingInput + '.' + sign('RSA-SHA256', Buffer.from(signingInput, 'ascii'), signingKey).toString('base64url');
  }
  async function api(route, credential, body, expected = 200) {
    const response = await fetch(base + route, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + credential, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { model: 'model@1', infrastructure: 'local', harness: 'adapter', workflow: 'billing', tier: 'sandbox' };
  for (const deployment of ['payments', 'other']) {
    await api('policies', process.env.CANARY_OPERATOR_KEY, { ...scope, deployment, maxAgeMinutes: 60, paused: false });
    await api('validations', process.env.CANARY_VERIFIER_KEY, { deployment, version: 1,
      check: 'capability', verdict: 'pass', evidence: 'OIDC test' });
  }
  await api('controls', process.env.CANARY_OPERATOR_KEY, { action: 'prepare-note', requireApproval: false });
  const attempt = { ...scope, deployment: 'payments', id: 'oidc-attempt', action: 'prepare-note',
    actionDigest: 'a'.repeat(64) };
  const valid = token();
  assert.equal((await api('gates', valid, attempt)).decision, 'allow');
  assert.equal((await api('gates/oidc-attempt', valid)).deployment, 'payments');
  await api('gates', valid, { ...attempt, id: 'unauthorized-deployment', deployment: 'other' }, 403);
  await api('claims', valid, { id: attempt.id, actionDigest: attempt.actionDigest }, 403);
  await api('dashboard', valid, undefined, 403);

  for (const invalid of [
    token({ iss: 'https://other.example.test' }),
    token({ aud: 'another-resource' }),
    token({ aud: [audience, 'another-resource'] }),
    token({ sub: 'service:unmapped' }),
    token({ exp: seconds }),
    token({ exp: undefined }),
    token({ nbf: seconds + 30 }),
    token({ iat: seconds + 30 }),
    token({}, { kid: 'unrecognized' }),
    token({}, { typ: 'JWT' }),
    token({}, { alg: 'HS256' }),
    token({}, { jku: 'https://other.example.test/keys' }),
    token({}, { crit: ['test'] }),
    token({}, {}, nextKeys.privateKey),
  ]) {
    await api('gates/oidc-attempt', invalid, undefined, 401);
  }
  const nextJwk = { ...nextKeys.publicKey.export({ format: 'jwk' }), kid: 'workload-2' };
  await writeFile(path, JSON.stringify({ ...config, oidcIssuers: [{
    issuer, audience, tokenType: 'JWT', jwks: { keys: [jwk, nextJwk] },
  }] }));
  const rotated = createIdentity(process.env, false);
  assert.equal(rotated.authenticate('Bearer ' + valid), null);
  const firstGeneration = token({}, { typ: 'JWT' });
  const nextGeneration = token({}, { kid: 'workload-2', typ: 'JWT' }, nextKeys.privateKey);
  assert.equal(rotated.authenticate('Bearer ' + firstGeneration)?.id, principal.id);
  assert.equal(rotated.authenticate('Bearer ' + nextGeneration)?.id, principal.id);
  assert.equal(rotated.authenticate('Bearer ' + nextGeneration)?.expiresAt, claims.exp * 1000);

  const evidence = await api('evidence', process.env.CANARY_VERIFIER_KEY);
  assert.equal(verifyEvidence(evidence).entries, evidence.entries.length);
  assert.ok(evidence.entries.some(entry => entry.actor === 'ingest:payment-adapter' && entry.kind === 'gate.decision'));
  assert.ok(!JSON.stringify(evidence).includes(valid));
  t.mock.timers.tick(120_000);
  await api('gates/oidc-attempt', valid, undefined, 401);
});
