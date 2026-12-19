import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';

test('runtime responses are requested, acknowledged and required before resolution; drills measure response time', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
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
  const scope = { deployment: 'responder', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const attempt = id => ({ ...scope, id, action: 'act', actionDigest: digestAction(id) });
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('controls', 'operator', { action: 'act', requireApproval: false });
  const validate = evidence => api('validations', 'verifier', { deployment: 'responder', version: 1, check: 'capability',
    verdict: 'pass', evidence });
  await validate('initial');
  await api('assurance/profiles', 'operator', { deployment: 'responder', runtimeMonitor: 'hold' });

  // Drill: same response path, no hold, measured acknowledgement time.
  const drill = await api('monitor/signals', 'ingest', { id: 'drill-1', deployment: 'responder', kind: 'other',
    severity: 'critical', detail: 'Quarterly response drill', drill: true });
  assert.equal(drill.action, 'drill_response_requested');
  assert.equal((await api('gates', 'ingest', attempt('during-drill'))).decision, 'allow');
  await api('monitor/signals', 'ingest', { id: 'drill-1', deployment: 'responder', kind: 'other',
    severity: 'critical', detail: 'Quarterly response drill' }, 409);
  for (const action of ['stop_dispatched', 'revoke_access', 'rollback']) {
    await api('monitor/responses', 'ingest', { signalId: 'drill-1', action, status: 'done', evidence: 'drill step ' + action });
  }

  const held = await api('monitor/signals', 'ingest', { id: 'live-1', deployment: 'responder', kind: 'resource_abuse',
    severity: 'critical', detail: 'Unbounded tool loop' });
  assert.equal(held.action, 'incident_hold');
  const monitoring = await api('monitoring', 'operator');
  assert.ok(monitoring.signals.some(signal => signal.kind === 'response_pending' && signal.subject === 'live-1'));
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'pause_admission', status: 'done', evidence: 'x' }, 409);
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'stop_dispatched', status: 'paused', evidence: 'x' }, 400);
  await api('monitor/responses', 'operator', { signalId: 'live-1', action: 'stop_dispatched', status: 'done', evidence: 'x' }, 403);

  await api('incidents/contain', 'operator', { id: held.incident_id, note: 'Loop disabled' });
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'stop_dispatched', status: 'done', evidence: 'Workers drained' });
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'stop_dispatched', status: 'failed', evidence: 'retry' }, 409);
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'revoke_access', status: 'not_applicable', evidence: 'No standing access' });
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'rollback', status: 'failed', evidence: 'Partial rollback' });
  await validate('after containment');
  const blocked = await api('incidents/resolve', 'verifier', { id: held.incident_id, note: 'Verified' }, 409);
  assert.equal(blocked, 'Acknowledge runtime response actions before resolution: live-1/rollback');
  await api('monitor/responses', 'ingest', { signalId: 'live-1', action: 'rollback', status: 'done', evidence: 'Rollback completed' });
  assert.equal((await api('incidents/resolve', 'verifier', { id: held.incident_id, note: 'Verified' })).status, 'resolved');
  assert.equal((await api('gates', 'ingest', attempt('after-resolution'))).decision, 'allow');

  const report = await api('monitor/responses?deployment=responder', 'verifier');
  assert.equal(report.drills.acknowledged, 3);
  assert.equal(report.live.acknowledged, 3);
  assert.equal(report.live.open, 0);
  assert.ok(Number.isInteger(report.drills.median_ms) && report.drills.median_ms >= 0);
  assert.ok(!(await api('monitoring', 'operator')).signals.some(signal => signal.kind === 'response_pending'));

  // Evaluation artifacts must be referenced by digest.
  await api('validations', 'verifier', { deployment: 'responder', version: 1, check: 'capability', verdict: 'pass',
    evidence: 'bad artifact', evaluation: { suite: 's', suiteVersion: '1', datasetDigest: digestAction('d'), heldOut: true,
      metric: 'm', score: 1, threshold: 0.5, artifactDigest: 'not-a-digest' } }, 400);
});
