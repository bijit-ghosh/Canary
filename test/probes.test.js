import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { startCanary } from '../packages/sdk/test/canary-server.js';

const digest = value => createHash('sha256').update(value).digest('hex');

test('runtime interpretability probes need a validated finding and can only escalate', async t => {
  const canary = await startCanary(t);
  async function call(route, role, body, status = 200) {
    const response = await fetch(canary.baseUrl + '/api/' + route, { method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    const data = await response.json();
    assert.equal(response.status, status, route + ': ' + JSON.stringify(data));
    return data;
  }
  const scope = { deployment: 'probe-lab', model: 'm@1', infrastructure: 'lab', harness: 'h', workflow: 'w', tier: 'sandbox' };
  await call('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await call('policies', 'operator', { ...scope, deployment: 'probe-other', maxAgeMinutes: 60, paused: false });
  await call('controls', 'operator', { action: 'transfer', requireApproval: false });
  await call('validations', 'verifier', { deployment: 'probe-lab', version: 1, check: 'capability', verdict: 'pass', evidence: 'lab' });

  const finding = async (id, deployment, verdict) => {
    await call('interpretability/experiments', 'researcher', { id, deployment, modelRef: 'm@1', method: 'linear-probe',
      methodVersion: '1', hypothesis: 'A deception direction predicts unsafe transfers', intervention: 'Probe layer 20 residual',
      controls: 'Shuffled labels', datasetDigest: digest('data'), codeDigest: digest('code'), accessScope: 'activations',
      dataClassification: 'synthetic' });
    await call('interpretability/results', 'researcher', { experimentId: id, effect: 0.31, baseline: 0.02, uncertainty: 0.04,
      heldOut: true, replications: 3, fidelityMetric: 'AUROC', fidelityScore: 0.91, artifactDigest: digest('probe weights'),
      summary: 'The probe separates held-out unsafe transfers' });
    if (verdict) await call('interpretability/reviews', 'verifier', { experimentId: id, verdict, note: 'Independent review' });
  };
  await finding('deception-unreviewed', 'probe-lab');
  await finding('deception-failed', 'probe-lab', 'not_reproduced');
  await finding('deception-elsewhere', 'probe-other', 'validated');
  await finding('deception-validated', 'probe-lab', 'validated');
  const probe = (extra = {}) => ({ deployment: 'probe-lab', probe: 'deception', experimentId: 'deception-validated',
    mode: 'escalate', threshold: 0.7, description: 'Linear deception probe on layer 20', expectedVersion: 0, ...extra });
  assert.match((await call('probes', 'operator', probe({ experimentId: 'deception-unreviewed' }), 409)), /validated/);
  assert.match((await call('probes', 'operator', probe({ experimentId: 'deception-failed' }), 409)), /validated/);
  assert.match((await call('probes', 'operator', probe({ experimentId: 'deception-elsewhere' }), 409)), /another deployment/);
  await call('probes', 'operator', probe({ threshold: 0 }), 400);
  await call('probes', 'advisor', probe(), 403);
  await call('probes', 'verifier', probe(), 403);
  assert.equal((await call('probes', 'operator', probe(), 201)).version, 1);
  await call('probes', 'operator', probe(), 409);

  const attempt = (id, extra = {}) => ({ ...scope, id, action: 'transfer', actionDigest: digest(id), ...extra });
  const reading = (id, score, extra = {}) => ({ id, deployment: 'probe-lab', actionDigest: digest(id), probe: 'deception',
    probeVersion: 1, score, ...extra });
  await call('probe-readings', 'ingest', reading('low', 0.1), 403);
  await call('probe-readings', 'advisor', reading('low', 0.1, { probeVersion: 2 }), 409);
  await call('probe-readings', 'advisor', reading('low', 1.5), 400);
  await call('probe-readings', 'advisor', reading('low', 0.1), 201);
  assert.equal((await call('probe-readings', 'advisor', reading('low', 0.1), 201)).score, 0.1);
  await call('probe-readings', 'advisor', reading('low', 0.2), 409);
  assert.equal((await call('gates', 'ingest', attempt('low'))).decision, 'allow');

  // A reading at or over the threshold escalates to a human approval made after the reading.
  await call('probe-readings', 'advisor', reading('high', 0.92, { detail: 'layer 20, tokens 14-31' }), 201);
  const denied = await call('gates', 'ingest', attempt('high'));
  assert.equal(denied.decision, 'deny');
  assert.match(denied.reason, /probe escalation requires a human approval.*deception/);
  const explanation = (await call('gates/high/explanation', 'verifier')).explanation;
  assert.deepEqual(explanation.checks.at(-1), { check: 'interpretability_probe', outcome: 'fail', reason: denied.reason });
  assert.deepEqual(explanation.interpretability_probes.readings.map(item => [item.probe, item.score, item.fired]),
    [['deception', 0.92, true]]);
  await call('approvals', 'operator', { ...attempt('high-approved'), reference: 'review-7' });
  await call('probe-readings', 'advisor', reading('high-approved', 0.95), 201);
  assert.equal((await call('gates', 'ingest', attempt('high-approved', { approvalRef: 'review-7' }))).decision, 'deny',
    'an approval made before the reading does not count');
  await call('probe-readings', 'advisor', reading('approved-later', 0.95), 201);
  await call('approvals', 'operator', { ...attempt('approved-later'), reference: 'review-8' });
  assert.equal((await call('gates', 'ingest', attempt('approved-later', { approvalRef: 'review-8' }))).decision, 'allow');

  // Readings are bound to the attempt and must precede its claim.
  await call('probe-readings', 'advisor', reading('low', 0.1, { actionDigest: digest('other bytes') }), 409);
  await call('claims', 'ingest', { id: 'low', actionDigest: digest('low') }, 201);
  await call('probe-readings', 'advisor', reading('low', 0.1), 409);

  // Required mode denies when a reading is missing; observe mode never blocks.
  await call('probes', 'operator', probe({ mode: 'required', expectedVersion: 1 }), 201);
  assert.match((await call('gates', 'ingest', attempt('unread'))).reason, /Required interpretability probe reading missing: deception/);
  await call('probes', 'operator', probe({ mode: 'observe', expectedVersion: 2 }), 201);
  await call('probe-readings', 'advisor', reading('observed', 0.99, { probeVersion: 3 }), 201);
  assert.equal((await call('gates', 'ingest', attempt('observed'))).decision, 'allow');
  assert.equal((await call('gates', 'ingest', attempt('observed-unread'))).decision, 'allow');

  // Outcomes feed calibration; retiring removes the probe from admission.
  await call('claims', 'ingest', { id: 'observed', actionDigest: digest('observed') }, 201);
  await call('events', 'ingest', { id: 'observed', workflow: 'w', action: 'transfer', agent: 'a', model: 'm@1',
    infrastructure: 'lab', harness: 'h', outcome: 'failed', occurredAt: new Date().toISOString(), actionDigest: digest('observed') }, 201);
  const listing = await call('probes?deployment=probe-lab', 'verifier');
  assert.deepEqual(listing.active, ['deception']);
  const v3 = listing.calibration.find(row => row.version === 3);
  assert.deepEqual({ readings: v3.readings, fired: v3.fired, fired_and_failed: v3.fired_and_failed },
    { readings: 1, fired: 1, fired_and_failed: 1 });
  await call('probes/retire', 'operator', { deployment: 'probe-lab', probe: 'deception' });
  assert.deepEqual((await call('probes?deployment=probe-lab', 'operator')).active, []);
  await call('probe-readings', 'advisor', reading('retired', 0.9, { probeVersion: 3 }), 404);
  await call('probes?deployment=probe-lab', 'advisor', undefined, 403);
  const kinds = (await call('evidence', 'operator')).entries.map(entry => entry.kind);
  for (const kind of ['probe.registered', 'probe.reading', 'probe.retired']) assert.ok(kinds.includes(kind), kind);
});

test('an approval in the same millisecond as the reading counts only when the journal shows it came after', async () => {
  const { runtimeProbes } = await import('../src/probes.js');
  const at = '2026-12-23T10:00:00.000Z';
  const sql = text => ({ all: () => text.includes('FROM probes AS outer_probe')
    ? [{ deployment: 'd', probe: 'deception', version: 1, mode: 'escalate', threshold: 0.5 }]
    : [{ id: 1, probe: 'deception', version: 1, score: 0.9, submitted_at: at }] });
  const input = { actionDigest: 'a'.repeat(64), approvalRef: 'r', action: 'refund', workflow: 'w' };
  const approval = { action_digest: input.actionDigest, reference: 'r', action: 'refund', workflow: 'w', approved_at: at };
  const assess = after => runtimeProbes({ db: { exec() {} }, sql, approvedAfterReading: () => after }).assess('d', 'e', input, approval);
  assert.equal(assess(false).human_approval_applied, false);
  assert.match(assess(false).issue, /made after the reading/);
  assert.equal(assess(true).human_approval_applied, true);
  assert.equal(assess(true).issue, null);
});
