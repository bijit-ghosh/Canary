import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { createCanaryClient, digestAction } from '../src/client.js';
import { verifyEvidence } from '../src/evidence.js';
import { createGovernedRuntime } from '../src/runtime.js';

test('protected actions require current purpose and consent bound to the exact action', async t => {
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
  const intent = 'customer-request';
  const digest = digestAction('exact action document');
  const attempt = { ...scope, action, intent, actionDigest: digest };
  const rule = { deployment: scope.deployment, action, allowedIntents: [intent, 'legal-obligation'],
    maxAgeSeconds: 180, expectedVersion: 0 };
  await api('policies', 'operator', { ...scope, paused: false, maxAgeMinutes: 60 });
  await api('controls', 'operator', { action, requireApproval: false });
  await api('controls', 'operator', { action: 'public-message', requireApproval: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'Validated export workflow' });
  await api('intent/rules', 'verifier', rule, 403);
  assert.equal((await api('intent/rules', 'operator', rule)).version, 1);
  assert.deepEqual((await api('intent/rules', 'verifier')).rules[0].allowed_intents, [intent, 'legal-obligation']);

  const postGate = (id, overrides) => api('gates', 'ingest', { ...attempt, id, ...overrides });
  assert.match((await postGate('missing-intent', { intent: undefined })).reason, /outside the rule allowlist/);
  assert.match((await postGate('unknown-intent', { intent: 'commercial-export' })).reason, /outside the rule allowlist/);
  assert.match((await postGate('no-consent')).reason, /consent attestation/);

  const attestation = {
    deployment: scope.deployment, action, intent, actionDigest: digest, consent: 'granted',
    evidence: 'consent-record-247', ruleVersion: 1, policyVersion: 1, controlVersion: 1,
    expiresAt: new Date(Date.now() + 90_000).toISOString(),
  };
  const attest = (id, overrides, role = 'verifier', status = 200) =>
    api('intent/attestations', role, { ...attestation, id, ...overrides }, status);
  await attest('spoofed', {}, 'ingest', 403);
  await attest('spoofed', {}, 'operator', 403);
  await attest('invalid-expiry', { expiresAt: new Date(Date.now() + 181_000).toISOString() }, 'verifier', 400);
  await attest('different-digest');
  assert.match((await postGate('different-digest', { actionDigest: digestAction('different document') })).reason, /consent attestation/);
  await attest('different-intent');
  assert.match((await postGate('different-intent', { intent: 'legal-obligation' })).reason, /consent attestation/);
  await attest('different-action');
  assert.match((await postGate('different-action', { action: 'public-message' })).reason, /different action/);

  await attest('withdrawn');
  assert.equal((await postGate('withdrawn')).decision, 'allow');
  await attest('withdrawn', { consent: 'denied', evidence: 'consent-withdrawal-247' });
  const refused = await api('claims', 'ingest', { id: 'withdrawn', actionDigest: digest }, 409);
  assert.match(refused.reason, /withdrawn/);

  const shortExpiry = new Date(Date.now() + 2_000).toISOString();
  const success = await attest('allowed', { expiresAt: shortExpiry });
  assert.deepEqual(await attest('allowed', { expiresAt: shortExpiry }), success);
  const admission = await api('admissions', 'ingest', { ...attempt, id: 'allowed' }, 201);
  assert.equal(admission.expires_at, shortExpiry);
  await attest('allowed', { consent: 'denied' }, 'verifier', 409);
  t.mock.timers.tick(3_000);
  const reported = await api('events', 'ingest', { ...attempt, id: 'allowed', agent: 'adapter',
    occurredAt: admission.claimed_at, outcome: 'succeeded' }, 201);
  assert.equal(reported.result, 'passed');

  await attest('old-rule');
  assert.equal((await api('intent/rules', 'operator', { ...rule, expectedVersion: 1, maxAgeSeconds: 60 })).version, 2);
  assert.match((await postGate('old-rule')).reason, /current consent/);

  await attest('runtime-consent', { ruleVersion: 2, expiresAt: new Date(Date.now() + 30_000).toISOString() });
  const client = createCanaryClient({ baseUrl: new URL(base).origin, key: process.env.CANARY_INGEST_KEY });
  const runtime = createGovernedRuntime({ client, scope, agent: 'support-adapter', allowedActions: [action],
    dispatch: ({ actionBytes }) => actionBytes.toString() });
  assert.equal(await runtime.execute({ id: 'runtime-consent', action, intent, actionBytes: 'exact action document' }),
    'exact action document');
  const dashboard = await api('dashboard', 'verifier');
  assert.equal(dashboard.events.find(event => event.id === 'runtime-consent').result, 'passed');

  const exported = await api('evidence', 'verifier');
  assert.equal(verifyEvidence(exported).entries, exported.entries.length);
  assert.ok(exported.entries.some(entry => entry.kind === 'execution.claimed' &&
    JSON.parse(entry.data).intent_attestation_id === success.id));
  assert.equal(exported.entries.filter(entry => entry.kind === 'intent.consent_attested' &&
    JSON.parse(entry.data).event_id === 'allowed').length, 1);
});
