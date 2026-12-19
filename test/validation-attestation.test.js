import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { validationAttestations, validationSigningBytes } from '../src/validation-attestation.js';

const signingKeys = generateKeyPairSync('ed25519');
const deployment = 'support-demo';
const publicPem = pair => pair.publicKey.export({ type: 'spki', format: 'pem' });
const configuration = (pair = signingKeys) => JSON.stringify({
  [deployment]: { keys: { evaluator: publicPem(pair) }, maxAgeSeconds: 300 },
});

function attest(body, { issuedAt = new Date().toISOString(), nonce = randomUUID(), pair = signingKeys } = {}) {
  const envelope = { keyId: 'evaluator', issuedAt, nonce };
  return { ...body, attestation: { ...envelope,
    signature: sign(null, validationSigningBytes(body, envelope), pair.privateKey).toString('base64url') } };
}

test('protected deployment refuses unsigned history, altered results, stale signatures, and replay', async t => {
  Object.assign(process.env, {
    CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'demo-operator', CANARY_VERIFIER_KEY: 'demo-verifier', CANARY_INGEST_KEY: 'demo-ingest',
    CANARY_AUDITOR_KEY: '', CANARY_VALIDATION_ATTESTATION: configuration(),
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  async function api(path, role, body, status = 200) {
    const response = await fetch(base + path, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }

  const result = { deployment, version: 1, check: 'capability', verdict: 'pass', evidence: 'fixture:evaluation-1' };
  const attempt = { deployment, model: 'Example model', infrastructure: 'Example cloud',
    harness: 'Support automation', workflow: 'Customer support', tier: 'sandbox',
    action: 'classify_ticket', actionDigest: 'a'.repeat(64) };
  const blocked = await api('/api/gates', 'ingest', { id: 'old-unsigned', ...attempt });
  assert.equal(blocked.decision, 'deny');
  const status = await api('/api/dashboard', 'operator');
  assert.ok(JSON.stringify(status.policies).includes('untrusted'));
  assert.match(await api('/api/validations', 'verifier', result, 403), /requires a signed validation/);
  assert.match(await api('/api/validations', 'verifier', {
    ...attest(result), evidence: 'tampered',
  }, 403), /Invalid validation attestation signature/);
  assert.match(await api('/api/validations', 'verifier', attest(result, {
    issuedAt: new Date(Date.now() - 301_000).toISOString(),
  }), 403), /clock window/);
  assert.match(await api('/api/validations', 'verifier', attest(result, {
    issuedAt: new Date(Date.now() + 31_000).toISOString(),
  }), 403), /clock window/);
  assert.match(await api('/api/validations', 'verifier', attest(result, {
    issuedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  }), 400), /canonical UTC/);
  const signed = attest(result);
  const stored = await api('/api/validations', 'verifier', signed);
  assert.match(await api('/api/validations', 'verifier', signed, 409), /already accepted/);
  const allowed = await api('/api/gates', 'ingest', { id: 'fresh-signed', ...attempt });
  assert.equal(allowed.decision, 'allow');
  await api('/api/claims', 'ingest', { id: 'fresh-signed', actionDigest: attempt.actionDigest }, 201);

  const { entries } = await api('/api/evidence', 'verifier');
  const attested = entries.filter(entry => entry.kind === 'safety.validation_attested').map(entry => JSON.parse(entry.data));
  assert.equal(attested.length, 1);
  assert.equal(attested[0].validation_id, stored.id);
  assert.match(attested[0].key_fingerprint, /^[a-f0-9]{64}$/);
});

test('protected status persists across key retirement and fingerprint replacement', () => {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec('CREATE TABLE validations (id INTEGER PRIMARY KEY); INSERT INTO validations VALUES (1), (2);');
    const setup = config => validationAttestations({ db, sql: query => db.prepare(query),
      field: (body, key) => body[key], fail: (_, message) => { throw new Error(message); },
      now: () => new Date().toISOString(), record() {}, configuration: config });
    const result = { deployment, version: 1, check: 'capability', verdict: 'pass', evidence: 'fixture' };
    const first = setup(configuration());
    assert.equal(first.trusts(deployment, 1), false);
    first.record(2, first.verify(attest(result)));
    assert.equal(first.trusts(deployment, 2), true);
    const replacement = setup(configuration(generateKeyPairSync('ed25519')));
    assert.equal(replacement.trusts(deployment, 2), false);
    const noKeys = setup(undefined);
    assert.equal(noKeys.trusts(deployment, 2), false);
    assert.equal(noKeys.trusts('ordinary-deployment', 9), true);
    assert.throws(() => noKeys.verify(result), /No attestation signing keys/);
  } finally {
    db.close();
  }
});
