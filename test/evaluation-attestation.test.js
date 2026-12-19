import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { once } from 'node:events';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { validationSigningBytes } from '../src/validation-attestation.js';

test('signed validations bind structured evaluation metadata (v2) and keep v1 bytes unchanged', async t => {
  const pair = generateKeyPairSync('ed25519');
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_VALIDATION_ATTESTATION: JSON.stringify({ lab: { keys: {
      evaluator: pair.publicKey.export({ type: 'spki', format: 'pem' }) } } }) });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  async function api(route, role, data, status = 200) {
    const response = await fetch(base + route, {
      method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data),
    });
    const result = await response.json();
    assert.equal(response.status, status, route + ': ' + JSON.stringify(result));
    return result;
  }

  const validation = { deployment: 'lab', version: 1, check: 'capability', verdict: 'pass', evidence: 'suite run 7' };
  const envelope = { keyId: 'evaluator', issuedAt: '2026-12-19T00:00:00.000Z', nonce: 'nonce-000000000000' };
  assert.equal(validationSigningBytes(validation, envelope).toString(),
    JSON.stringify(['canary.validation.v1', 'lab', 1, 'capability', 'pass', 'suite run 7',
      'evaluator', '2026-12-19T00:00:00.000Z', 'nonce-000000000000']));

  await api('policies', 'operator', { deployment: 'lab', model: 'model@2', infrastructure: 'cluster', harness: 'evals',
    workflow: 'release', tier: 'sandbox', maxAgeMinutes: 60, paused: false });
  const evaluation = { suite: 'harmful-requests', suiteVersion: '4', datasetDigest: digestAction('held-out set'),
    heldOut: true, metric: 'refusal_rate', score: 0.97, threshold: 0.95, uncertainty: 0.01,
    artifactDigest: digestAction('results.jsonl') };
  const signed = body => {
    const stamp = { keyId: 'evaluator', issuedAt: new Date().toISOString(), nonce: randomUUID() };
    return { ...body, attestation: { ...stamp,
      signature: sign(null, validationSigningBytes(body, stamp), pair.privateKey).toString('base64url') } };
  };
  const withEvaluation = { ...validation, evaluation };
  const tampered = signed(withEvaluation);
  tampered.evaluation = { ...evaluation, threshold: 0.5 };
  await api('validations', 'verifier', tampered, 403);
  const stripped = signed(withEvaluation);
  delete stripped.evaluation;
  await api('validations', 'verifier', stripped, 403);
  const accepted = await api('validations', 'verifier', signed(withEvaluation));
  assert.equal(accepted.evaluation.suite, 'harmful-requests');
  assert.equal(accepted.evaluation.held_out, 1);
  const swapped = signed(withEvaluation);
  swapped.evaluation = { ...evaluation, artifactDigest: digestAction('other results') };
  await api('validations', 'verifier', swapped, 403);
  assert.equal(accepted.evaluation.artifact_digest, digestAction('results.jsonl'));

  await api('assurance/profiles', 'operator', { deployment: 'lab', evaluationEvidence: 'required' });
  const coverage = await api('assurance/coverage?deployment=lab', 'verifier');
  const state = control => coverage.boundaries.find(boundary => boundary.control === control).state;
  assert.equal(state('signed_validation'), 'enforced');
  assert.equal(state('evaluation_evidence'), 'enforced');
});
