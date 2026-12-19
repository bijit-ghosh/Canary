import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { createCanaryClient, digestAction } from '../src/client.js';

test('model profile reviews, restrictions, expiration, and revision govern execution', async t => {
  const initial = new Date('2026-01-01T12:00:00.000Z');
  t.mock.timers.enable({ apis: ['Date'], now: initial });
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function api(route, role, body, status = 200) {
    const response = await fetch(base + route, {
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      method: body === undefined ? 'GET' : 'POST', body: body === undefined ? undefined : JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'support', model: 'assistant@1', infrastructure: 'private-cloud',
    harness: 'support-adapter', workflow: 'customer-support', tier: 'sandbox' };
  const action = 'export-message';
  const digest = digestAction('exact action document');
  const attempt = { ...scope, action, actionDigest: digest };
  await api('policies', 'operator', { ...scope, paused: false, maxAgeMinutes: 1440 });
  await api('controls', 'operator', { action, requireApproval: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'Sandbox validation' });
  const profile = {
    deployment: scope.deployment, model: scope.model, expectedRevision: 0, owner: 'model-risk',
    promptVersion: 'prompt-1', approvedUse: 'Support requests',
    trainingData: { status: 'provider_reported', reference: 'model-card-1', approximateVolume: 'Unknown' },
    clientData: { training: 'unknown', fineTuning: 'prohibited', evaluation: 'unknown', retention: 'allowed' },
    prohibitedClientUses: ['training'], requiredChecks: ['client_data', 'behavior'],
  };
  const gate = id => api('gates', 'ingest', { ...attempt, id });
  const review = (revision, check, source = 'independently_verified', role = 'verifier', status = 200) =>
    api('model-assurance/reviews', role, { deployment: scope.deployment, revision, check, source,
      verdict: 'pass', reference: 'evidence-1', method: 'Independent review', validHours: 1 }, status);
  await api('model-assurance', 'operator', profile);
  assert.match((await gate('unknown-terms')).reason, /Client data terms/);
  profile.clientData.training = 'prohibited';
  await api('model-assurance', 'operator', { ...profile, expectedRevision: 1 });
  await api('model-assurance', 'operator', { ...profile, expectedRevision: 1 }, 409);
  await review(1, 'client_data', 'independently_verified', 'verifier', 409);
  await review(2, 'client_data', 'independently_verified', 'operator', 403);
  await review(2, 'client_data');
  await review(2, 'behavior', 'provider_reported');
  assert.match((await gate('missing-review')).reason, /behavior/);
  await review(2, 'behavior');
  assert.equal((await gate('old-revision')).decision, 'allow');
  await api('model-assurance', 'operator', { ...profile, expectedRevision: 2, promptVersion: 'prompt-2' });
  await review(3, 'client_data');
  await review(3, 'behavior');
  assert.match((await api('claims', 'ingest', { id: 'old-revision', actionDigest: digest }, 409)).reason, /profile changed/);
  const admission = await api('admissions', 'ingest', { ...attempt, id: 'current-version' }, 201);
  assert.equal(admission.decision, 'allow');
  const trace = await api('model-assurance/trace?id=current-version', 'verifier');
  assert.equal(trace.model_assurance_revision, 3);
  assert.equal(trace.registered_prompt_version, 'prompt-2');
  assert.equal(trace.gate.decision, 'allow');
  assert.ok(trace.gate.at);
  assert.ok(trace.claimed_at);
  assert.equal(trace.outcome, null);
  await api('model-assurance/trace?id=current-version', 'ingest', undefined, 403);
  const inventory = await api('model-assurance', 'verifier');
  assert.equal(inventory.profiles[0].issue, null);
  await api('model-assurance', 'ingest', undefined, 403);
  t.mock.timers.tick(3_600_001);
  assert.match((await gate('expired-review')).reason, /client_data/);
});
