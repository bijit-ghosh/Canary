import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { validationSigningBytes } from '../src/validation-attestation.js';

test('protected deployments require current signed evidence and stay protected on key removal', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'canary-attestation-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));

  async function start(configuration) {
    const runner = `import { once } from 'node:events'; import { server } from './src/server.js';
      if (!server.listening) await once(server, 'listening'); console.log(server.address().port);`;
    const keys = { operator: 'operator-at-test-0000000000', verifier: 'verifier-at-test-0000000000',
      ingest: 'ingest-at-test-000000000000' };
    const child = spawn(process.execPath, ['--input-type=module', '-e', runner], {
      cwd: new URL('../', import.meta.url),
      env: { ...process.env, CANARY_DEMO: '0', HOST: '127.0.0.1', PORT: '0',
        CANARY_DB: join(directory, 'canary.sqlite'), CANARY_CREDENTIALS_FILE: '',
        CANARY_OPERATOR_KEY: keys.operator, CANARY_VERIFIER_KEY: keys.verifier, CANARY_INGEST_KEY: keys.ingest,
        CANARY_VALIDATION_ATTESTATION: configuration ?? '' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    child.stderr.setEncoding('utf8').on('data', part => { log += part; });
    const port = await Promise.race([
      once(child.stdout, 'data').then(([data]) => Number(String(data).trim())),
      once(child, 'exit').then(() => { throw new Error(log || 'Canary exited before listening'); }),
    ]);
    return {
      async post(path, role, body, expected = 200) {
        const response = await fetch('http://127.0.0.1:' + port + '/api/' + path, {
          method: 'POST', headers: { Authorization: 'Bearer ' + keys[role], 'Content-Type': 'application/json' },
          body: JSON.stringify(body), signal: AbortSignal.timeout(5000),
        });
        const result = await response.json();
        assert.equal(response.status, expected, JSON.stringify(result));
        return result;
      },
      async stop() { const exit = once(child, 'exit'); child.kill(); await exit; },
    };
  }

  const pair = generateKeyPairSync('ed25519');
  const replacement = generateKeyPairSync('ed25519');
  const configure = ({ publicKey }) => JSON.stringify({
    protected: { keys: { evaluator: publicKey.export({ type: 'spki', format: 'pem' }) }, maxAgeSeconds: 300 },
  });
  const scope = { deployment: 'protected', model: 'sample@1', infrastructure: 'local',
    harness: 'test', workflow: 'support', tier: 'sandbox' };
  const validation = { deployment: 'protected', version: 1, check: 'capability', verdict: 'pass', evidence: 'review-01' };
  const signed = (key, issuedAt = new Date().toISOString()) => {
    const envelope = { keyId: 'evaluator', issuedAt, nonce: randomUUID() };
    return { ...validation, attestation: { ...envelope,
      signature: sign(null, validationSigningBytes(validation, envelope), key).toString('base64url') } };
  };
  const gate = id => ({ ...scope, id, action: 'draft', actionDigest: 'a'.repeat(64) });

  let server = await start();
  try {
    await server.post('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
    await server.post('controls', 'operator', { action: 'draft', requireApproval: false });
    await server.post('validations', 'verifier', validation);
    assert.equal((await server.post('gates', 'ingest', gate('original-allow'))).decision, 'allow');
  } finally { await server.stop(); }

  server = await start(configure(pair));
  try {
    await server.post('validations', 'verifier', validation, 403);
    await server.post('claims', 'ingest', gate('original-allow'), 409);
    assert.equal((await server.post('gates', 'ingest', gate('unsigned-old'))).decision, 'deny');
    const body = signed(pair.privateKey);
    await server.post('validations', 'verifier', { ...body, verdict: 'fail' }, 403);
    await server.post('validations', 'verifier', signed(pair.privateKey, new Date(0).toISOString()), 403);
    await server.post('validations', 'verifier', body);
    await server.post('validations', 'verifier', body, 409);
    assert.equal((await server.post('gates', 'ingest', gate('signed'))).decision, 'allow');
  } finally { await server.stop(); }

  server = await start(configure(replacement));
  try {
    assert.equal((await server.post('gates', 'ingest', gate('rotated'))).decision, 'deny');
    await server.post('validations', 'verifier', signed(replacement.privateKey));
    assert.equal((await server.post('gates', 'ingest', gate('signed-new'))).decision, 'allow');
  } finally { await server.stop(); }

  server = await start();
  try {
    await server.post('validations', 'verifier', validation, 403);
    assert.equal((await server.post('gates', 'ingest', gate('config-removed'))).decision, 'deny');
  } finally { await server.stop(); }
});
