import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { verifyEvidence } from '../src/evidence.js';

test('risk treatment requires current versions and independent review of linked evidence', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-17T00:00:00.000Z') });
  Object.assign(process.env, {
    CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789',
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function api(route, role, body, expected = 200) {
    const response = await fetch(base + route, {
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET',
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { deployment: 'billing', model: 'example@1', infrastructure: 'private', harness: 'tool',
    workflow: 'billing', tier: 'sandbox' };
  const policy = { ...scope, maxAgeMinutes: 60, paused: false };
  await api('policies', 'operator', policy);
  await api('policies', 'operator', { ...policy, deployment: 'other' });
  await api('controls', 'operator', { action: 'refund', requireApproval: false });
  const requirement = await api('compliance/requirements', 'operator', {
    deployment: 'billing', action: 'refund', framework: 'Internal', reference: 'RISK-1',
    title: 'Refund control', owner: 'Security', cadenceDays: 30,
  });
  const validation = { deployment: 'billing', version: 1, check: 'capability', evidence: 'Sandbox review' };
  await api('validations', 'verifier', { ...validation, verdict: 'fail' });
  const [incident] = (await api('dashboard', 'operator')).incidents;
  const riskBody = { deployment: 'billing', title: 'Refund unauthorized', owner: 'Payments',
    severity: 'high', description: 'A payment could be refunded without proper authorization.',
    dueAt: '2026-12-16', incidentId: incident.id, requirementId: requirement.id };
  await api('risks', 'operator', { ...riskBody, deployment: 'other' }, 409);
  await api('risks', 'operator', { ...riskBody, incidentId: null, deployment: 'other' }, 409);
  await api('risks', 'operator', { ...riskBody, dueAt: '2026-02-30' }, 400);
  await api('risks', 'verifier', riskBody, 403);
  await api('risks', 'ingest', null, 403);
  const opened = await api('risks', 'operator', riskBody);
  assert.equal(opened.status, 'open');
  const current = async () => (await api('risks', 'verifier')).risks[0];
  assert.equal((await current()).overdue, true);

  const treatment = { id: opened.id, version: opened.version, strategy: 'mitigate', note: 'Corrected refund checks.' };
  const submitted = await api('risks/treat', 'operator', treatment);
  assert.equal(submitted.status, 'in_review');
  await api('risks/treat', 'operator', treatment, 409);
  const review = { id: opened.id, version: submitted.version, verdict: 'approve', note: 'Independent review.' };
  await api('risks/review', 'operator', review, 403);
  await api('risks/review', 'verifier', review, 409);

  await api('incidents/contain', 'operator', { id: incident.id, note: 'Corrected the failed check.' });
  t.mock.timers.tick(1000);
  await api('validations', 'verifier', { ...validation, verdict: 'pass' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Retest reviewed.' });
  await api('risks/review', 'verifier', review, 409);

  const attempt = { ...scope, id: 'verified-refund', action: 'refund', actionDigest: 'a'.repeat(64) };
  assert.equal((await api('gates', 'ingest', attempt)).decision, 'allow');
  await api('claims', 'ingest', attempt, 201);
  assert.equal((await api('events', 'ingest', {
    ...attempt, agent: 'billing-agent', outcome: 'succeeded', occurredAt: new Date().toISOString(),
  }, 201)).result, 'passed');
  const assessment = await api('compliance/assessments', 'verifier', {
    id: requirement.id, version: 1, policyVersion: 1, controlVersion: 1, verdict: 'pass',
    eventId: attempt.id, note: 'Matched the admitted action to the requirement.',
  });

  const resolved = await api('risks/review', 'verifier', review);
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.assessment_id, assessment.id);
  assert.equal((await current()).overdue, false);
  assert.equal((await current()).follow_up_required, false);

  await api('controls', 'operator', { action: 'refund', requireApproval: true });
  assert.equal((await current()).requirement_status, 'stale');
  assert.equal((await current()).follow_up_required, true);
  const reopened = await api('risks/review', 'verifier', {
    ...review, version: resolved.version, verdict: 'reopen', note: 'Control version changed.',
  });
  assert.equal(reopened.status, 'open');
  assert.equal((await current()).overdue, true);
  const evidence = await api('evidence', 'verifier');
  assert.equal(verifyEvidence(evidence).entries, evidence.entries.length);
  assert.deepEqual(evidence.entries.filter(entry => entry.kind.startsWith('risk.')).map(entry => entry.kind),
    ['risk.opened', 'risk.treatment_submitted', 'risk.treatment_verified', 'risk.reopened']);
});
