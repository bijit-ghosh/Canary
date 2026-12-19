import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { verifyEvidence } from '../src/evidence.js';

test('runtime monitor and evaluation evidence modes', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_AUDITOR_KEY: 'demo-auditor' });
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
  const scope = { deployment: 'monitored', model: 'model@1', infrastructure: 'local', harness: 'test',
    workflow: 'lab', tier: 'sandbox' };
  const attempt = id => ({ ...scope, id, action: 'run-eval', actionDigest: digestAction(id) });
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('controls', 'operator', { action: 'run-eval', requireApproval: false });

  // Evaluation evidence: verdicts must agree with score, threshold and uncertainty.
  const evaluation = { suite: 'refusal-suite', suiteVersion: '3', datasetDigest: digestAction('dataset'),
    heldOut: false, metric: 'pass_rate', score: 0.95, threshold: 0.9, uncertainty: 0.02 };
  await api('validations', 'verifier', { deployment: 'monitored', version: 1, check: 'capability', verdict: 'pass',
    evidence: 'run 1', evaluation: { ...evaluation, score: 0.91 } }, 400);
  await api('validations', 'verifier', { deployment: 'monitored', version: 1, check: 'capability', verdict: 'pass',
    evidence: 'run 1', evaluation: { ...evaluation, extra: 1 } }, 400);
  const stored = await api('validations', 'verifier', { deployment: 'monitored', version: 1, check: 'capability',
    verdict: 'pass', evidence: 'run 1', evaluation });
  assert.equal(stored.evaluation.held_out, 0);
  assert.equal((await api('gates', 'ingest', attempt('before-required'))).decision, 'allow');

  await api('assurance/profiles', 'operator', { deployment: 'monitored', evaluationEvidence: 'required' });
  const blocked = await api('gates', 'ingest', attempt('not-held-out'));
  assert.equal(blocked.reason, 'Fresh passing validation required: capability');
  const trace = await api('gates/not-held-out/explanation', 'verifier');
  assert.equal(trace.explanation.validation_checks[0].status, 'evaluation_required');
  await api('validations', 'verifier', { deployment: 'monitored', version: 1, check: 'capability', verdict: 'pass',
    evidence: 'run 2', evaluation: { ...evaluation, heldOut: true } });
  assert.equal((await api('gates', 'ingest', attempt('held-out'))).decision, 'allow');

  // Record mode keeps signals as evidence without holding admission.
  const recorded = await api('monitor/signals', 'ingest', { id: 'sig-1', deployment: 'monitored',
    kind: 'anomalous_output', severity: 'critical', detail: 'Unexpected tool arguments' });
  assert.equal(recorded.action, 'recorded');
  assert.equal((await api('gates', 'ingest', attempt('still-open'))).decision, 'allow');

  await api('assurance/profiles', 'operator', { deployment: 'monitored', evaluationEvidence: 'required',
    runtimeMonitor: 'hold' });
  await api('monitor/signals', 'ingest', { id: 'sig-2', deployment: 'monitored', kind: 'bad', severity: 'high', detail: 'x' }, 400);
  const low = await api('monitor/signals', 'ingest', { id: 'sig-2', deployment: 'monitored',
    kind: 'tool_error', severity: 'medium', detail: 'Retryable timeout' });
  assert.equal(low.action, 'recorded');
  const held = await api('monitor/signals', 'ingest', { id: 'sig-3', deployment: 'monitored', eventId: 'held-out',
    kind: 'data_exposure', severity: 'high', detail: 'Output contained a secret-shaped string' });
  assert.equal(held.action, 'incident_hold');
  assert.ok(held.incident_id > 0);
  const replay = await api('monitor/signals', 'ingest', { id: 'sig-3', deployment: 'monitored', eventId: 'held-out',
    kind: 'data_exposure', severity: 'high', detail: 'Output contained a secret-shaped string' });
  assert.equal(replay.replay, true);
  await api('monitor/signals', 'ingest', { id: 'sig-3', deployment: 'monitored',
    kind: 'data_exposure', severity: 'critical', detail: 'changed' }, 409);
  assert.equal((await api('claims', 'ingest', attempt('held-out'), 409)).reason, 'Active safety incident');
  assert.equal((await api('gates', 'ingest', attempt('after-hold'))).reason, 'Active safety incident');
  const evidence = await api(`incidents/${held.incident_id}/evidence`, 'operator');
  assert.equal(evidence.signals[0].kind, 'runtime_signal');
  assert.equal(evidence.signals[0].evidence.detail, 'Output contained a secret-shaped string');
  await api('assurance/profiles', 'operator', { deployment: 'monitored', runtimeMonitor: 'record' }, 409);

  // Checkpoints can be retained outside the service and verified against a later export.
  const checkpoint = await api('evidence/checkpoint', 'auditor');
  await api('evidence/checkpoint', 'ingest', undefined, 403);
  const exported = await api('evidence', 'auditor');
  const verified = verifyEvidence(exported, { format: 1, seq: checkpoint.seq, hash: checkpoint.hash });
  assert.equal(verified.trustedThrough, checkpoint.seq);
});
