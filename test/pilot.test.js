import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { verifyEvidence } from '../src/evidence.js';

test('sector pilots install paused and preserve existing controls and independent approval', async t => {
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_OPERATOR_KEY: 'operator-test-key-0123456789',
    CANARY_VERIFIER_KEY: 'verifier-test-key-0123456789',
    CANARY_INGEST_KEY: 'ingest-test-key-0123456789' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';

  async function api(route, role, body, expected = 200) {
    const response = await fetch(base + route, {
      method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer ' + process.env['CANARY_' + role.toUpperCase() + '_KEY'],
        'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, expected, JSON.stringify(result));
    return result;
  }

  const scope = { model: 'sample@1', infrastructure: 'private', harness: 'adapter', workflow: 'pilot' };
  const { profiles } = await api('pilots/profiles', 'operator');
  assert.deepEqual(profiles.map(profile => profile.id), ['banking', 'fintech', 'insurance', 'general']);
  await api('pilots/profiles', 'verifier', null, 403);
  const bank = { ...scope, profile: 'banking', deployment: 'bank-test', owner: 'Bank risk' };
  await api('pilots/install', 'verifier', bank, 403);
  const manifest = await api('pilots/install', 'operator', bank);
  assert.equal(manifest.replay, false);
  assert.equal((await api('pilots/install', 'operator', bank)).replay, true);
  await api('pilots/install', 'operator', { ...bank, owner: 'Other' }, 409);

  for (const profile of ['fintech', 'insurance', 'general']) {
    const pilot = await api('pilots/install', 'operator', { ...scope, profile, deployment: profile, owner: 'Risk' });
    assert.equal(pilot.actions.length, 3);
  }
  await api('controls', 'operator', { action: 'collision:release-payment', requireApproval: false });
  await api('pilots/install', 'operator', { ...bank, deployment: 'collision' }, 409);
  const dashboard = await api('dashboard', 'operator');
  assert.equal(dashboard.policies.length, 4);
  assert.equal(dashboard.compliance.length, 12);
  assert.ok(dashboard.policies.every(policy => policy.paused && policy.tier === 'sandbox'));
  assert.equal(dashboard.controls.find(control => control.action === 'collision:release-payment').require_approval, 0);

  const attempt = { ...scope, deployment: bank.deployment, tier: 'sandbox', action: manifest.actions[0].action,
    actionDigest: 'a'.repeat(64) };
  assert.equal((await api('gates', 'ingest', { ...attempt, id: 'paused' })).reason, 'Deployment paused');
  await api('policies', 'operator', { ...attempt, paused: false, maxAgeMinutes: 60 });
  await api('validations', 'verifier', { deployment: bank.deployment, version: 2,
    check: 'capability', verdict: 'pass', evidence: 'Independent sandbox review' });
  assert.match((await api('gates', 'ingest', { ...attempt, id: 'unapproved' })).reason, /approval/);
  const id = 'approved';
  await api('approvals', 'operator', { ...attempt, id, reference: 'authorized-1' });
  const execution = { ...attempt, id, approvalRef: 'authorized-1' };
  assert.equal((await api('gates', 'ingest', execution)).decision, 'allow');
  await api('claims', 'ingest', execution, 201);
  assert.equal((await api('events', 'ingest', { ...execution, agent: 'pilot-runner',
    outcome: 'succeeded', occurredAt: new Date().toISOString() }, 201)).result, 'passed');
  const { entries, format } = await api('evidence', 'verifier');
  assert.equal(verifyEvidence({ entries, format }).entries, entries.length);
  assert.equal(entries.filter(entry => entry.kind === 'pilot.installed').length, 4);
});
