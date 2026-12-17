import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('strict scaling, gate expiry, and incident containment and recovery', async t => {
  t.mock.timers.enable({ apis: ['Date'] });
  Object.assign(process.env, {
    CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789',
    CANARY_AUDITOR_KEY: 'auditor-test-key-0123456789',
  });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  async function api(path, role, body, status = 200) {
    const response = await fetch(base + path, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, status, JSON.stringify(result));
    return result;
  }

  const health = await fetch(new URL('/healthz', base));
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { status: 'ok' });
  await api('evidence', 'auditor');
  await api('dashboard', 'auditor', null, 403);
  await api('incidents/1/evidence', 'auditor', null, 403);

  const scope = { deployment: 'release-1', model: 'model@1', infrastructure: 'cloud', harness: 'runner', workflow: 'billing' };
  const policy = { ...scope, tier: 'sandbox', maxAgeMinutes: 1, paused: false };
  const actionDigest = 'a'.repeat(64);
  const attempt = { ...scope, action: 'refund', tier: 'sandbox', actionDigest };
  const validation = { deployment: scope.deployment, version: 1, check: 'capability', verdict: 'pass', evidence: 'run-42' };
  const outcome = () => ({ agent: 'billing-agent', outcome: 'succeeded', occurredAt: new Date().toISOString() });

  assert.match((await api('gates', 'ingest', { ...attempt, id: 'missing' })).reason, /Missing deployment/);
  await api('policies', 'operator', { ...policy, tier: 'production' }, 409);
  await api('policies', 'operator', policy);
  const initial = (await api('dashboard', 'operator')).policies[0];
  assert.equal(initial.validation_checks[0].status, 'missing');
  assert.deepEqual(initial.blockers, ['Fresh passing validation required: capability']);
  assert.equal((await api('events', 'ingest', {
    ...outcome(), id: 'no-gate', action: 'refund', ...Object.fromEntries(
      ['model', 'infrastructure', 'harness', 'workflow'].map(key => [key, scope[key]])),
  }, 201)).reason, 'Missing required execution gate');
  await api('policies', 'operator', { ...policy, tier: 'limited' }, 409);
  await api('controls', 'operator', { action: 'refund', requireApproval: true });
  await api('gates', 'ingest', { ...attempt, id: 'no-digest', actionDigest: undefined }, 400);
  await api('validations', 'verifier', validation);
  await api('approvals', 'operator', { ...attempt, id: 'changed-amount', reference: 'ticket-54' });
  assert.match((await api('gates', 'ingest', {
    ...attempt, id: 'changed-amount', approvalRef: 'ticket-54', actionDigest: 'b'.repeat(64),
  })).reason, /approval/);
  await api('validations', 'operator', validation, 403);
  assert.match((await api('gates', 'ingest', { ...attempt, id: 'no-approval' })).reason, /approval/);
  async function approved(id, tier = 'sandbox') {
    const approvalRef = 'approval-' + id;
    await api('approvals', 'operator', { ...attempt, id, reference: approvalRef });
    const event = { ...attempt, id, tier, approvalRef };
    return { event, gate: await api('gates', 'ingest', event) };
  }
  const first = await approved('allowed');
  assert.equal(first.gate.decision, 'allow');
  await api('gates', 'ingest', first.event, 409);
  assert.equal((await api('gates/allowed', 'ingest')).decision, 'allow');
  await api('claims', 'operator', first.event, 403);
  assert.match((await api('claims', 'ingest', { ...first.event, actionDigest: 'b'.repeat(64) }, 409)).reason, /digest/);
  const claimResponse = () => fetch(base + 'claims', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.CANARY_INGEST_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify(first.event),
  });
  const results = await Promise.all([claimResponse(), claimResponse()]);
  assert.deepEqual(results.map(result => result.status).sort(), [201, 409]);
  for (const result of results) await result.json();
  assert.equal((await api('gates/allowed', 'ingest')).claim.action_digest, actionDigest);
  const started = outcome();
  const beforeChange = await approved('changed-control');
  await api('controls', 'operator', { action: 'refund', requireApproval: true });
  assert.match((await api('claims', 'ingest', beforeChange.event, 409)).reason, /version changed/);

  t.mock.timers.tick(44_999);
  assert.equal((await api('dashboard', 'operator')).policies[0].validation_checks[0].status, 'current');
  t.mock.timers.tick(1);
  assert.equal((await api('dashboard', 'operator')).policies[0].validation_checks[0].status, 'expiring');
  t.mock.timers.tick(14_000);
  const delayed = await api('events', 'ingest', { ...first.event, ...started }, 201);
  assert.equal(delayed.result, 'passed');
  assert.equal(delayed.control_version, 1);
  await api('events', 'ingest', { ...first.event, ...started });
  await api('events', 'ingest', { ...first.event, ...started, outcome: 'failed' }, 409);
  const expiring = await approved('expiring');
  assert.equal(Date.parse(expiring.gate.expires_at) - Date.now(), 1000);
  const expiringClaim = await api('claims', 'ingest', expiring.event, 201);
  assert.equal(expiringClaim.expires_at, expiring.gate.expires_at);
  const unclaimed = await approved('unclaimed');
  t.mock.timers.tick(1000);
  assert.match((await api('claims', 'ingest', unclaimed.event, 409)).reason, /expired/);
  assert.equal((await api('events', 'ingest', { ...expiring.event, ...outcome() }, 201)).reason,
    'Execution outside the claim window');
  assert.equal((await api('events', 'ingest', { ...unclaimed.event, ...outcome() }, 201)).reason,
    'Missing required execution claim');
  const { incidents: [incident], policies: [heldPolicy] } = await api('dashboard', 'operator');
  assert.equal(incident.status, 'open');
  assert.equal(incident.owner, null);
  assert.equal(heldPolicy.active_incident_id, incident.id);
  assert.equal(heldPolicy.validation_checks[0].status, 'expired');
  assert.equal(heldPolicy.next_validation_expiry, null);
  assert.deepEqual(heldPolicy.blockers, [
    'Active incident #' + incident.id, 'Fresh passing validation required: capability',
  ]);
  const incidentPath = 'incidents/' + incident.id + '/evidence';
  await api(incidentPath, 'ingest', null, 403);
  const linked = await api(incidentPath, 'verifier');
  assert.deepEqual(linked.signals.map(signal => [signal.kind, signal.evidence.id]),
    [['event', 'expiring'], ['event', 'unclaimed']]);
  await api('incidents/triage', 'verifier', { id: incident.id }, 403);
  await api('incidents/triage', 'operator', { id: incident.id, severity: 'unknown', owner: 'Risk Ops' }, 400);
  await api('incidents/triage', 'operator', { id: incident.id, severity: 'high', owner: 'Risk Ops' });
  const triaged = (await api('dashboard', 'verifier')).incidents[0];
  assert.equal(triaged.severity, 'high');
  assert.equal(triaged.owner, 'Risk Ops');
  assert.equal((await approved('held')).gate.reason, 'Active safety incident');
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'reviewed' }, 409);
  await api('incidents/contain', 'operator', { id: incident.id, note: 'Restored the validation job.' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'reviewed' }, 409);
  t.mock.timers.tick(1);
  await api('validations', 'verifier', { ...validation, evidence: 'retest-43' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Independent retest passed.' });
  assert.equal((await approved('resumed')).gate.decision, 'allow');
  await api('incidents/triage', 'operator', { id: incident.id, severity: 'low', owner: 'Risk Ops' }, 409);

  await api('policies', 'operator', { ...policy, tier: 'limited' });
  await api('validations', 'verifier', validation, 409);
  await api('validations', 'verifier', { ...validation, version: 2 });
  assert.match((await approved('limited-incomplete', 'limited')).gate.reason, /safety/);
  await api('validations', 'verifier', { ...validation, version: 2, check: 'safety' });
  const beforeHold = await approved('limited-ready', 'limited');
  assert.equal(beforeHold.gate.decision, 'allow');
  await api('validations', 'verifier', { ...validation, version: 2, check: 'safety', verdict: 'fail' });
  assert.equal((await api('claims', 'ingest', beforeHold.event, 409)).reason, 'Active safety incident');
  assert.equal((await approved('limited-held', 'limited')).gate.reason, 'Active safety incident');
  const dashboard = await api('dashboard', 'operator');
  const validationIncident = dashboard.incidents[0];
  assert.notEqual(validationIncident.id, incident.id);
  assert.equal(dashboard.policies[0].validation_checks.find(check => check.check === 'safety').status, 'failed');
  const validationEvidence = await api('incidents/' + validationIncident.id + '/evidence', 'operator');
  assert.equal(validationEvidence.signals[0].kind, 'validation');
  assert.equal(validationEvidence.signals[0].evidence.verdict, 'fail');
  await api('incidents/9999/evidence', 'operator', null, 404);
  const { entries } = await api('evidence', 'verifier');
  assert.ok(entries.some(entry => entry.kind === 'incident.triaged' && JSON.parse(entry.data).owner === 'Risk Ops'));
  assert.equal(entries.filter(entry => entry.kind === 'execution.claimed').length, 2);
  assert.ok(entries.some(entry => entry.kind === 'execution.claim_denied' && JSON.parse(entry.data).reason.includes('already claimed')));
  assert.ok(entries.some(entry => entry.kind === 'event.conflict'));

});
