import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { openRaw, storageEnv } from './storage.js';

test('interpretability research is preregistered, provenance-checked, independently reviewed and never authorizes', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-interp-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const database = join(directory, 'canary.sqlite');
  Object.assign(process.env, { CANARY_DEMO: '1', ...storageEnv(t, database), HOST: '127.0.0.1', PORT: '0' });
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
  const scope = { deployment: 'research', model: 'm@1', infrastructure: 'lab', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const attempt = id => ({ ...scope, id, action: 'act', actionDigest: digestAction(id) });
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('policies', 'operator', { ...scope, deployment: 'elsewhere', maxAgeMinutes: 60, paused: false });
  await api('controls', 'operator', { action: 'act', requireApproval: false });

  // Research and advisory roles are isolated from admission, approval, validation and export.
  for (const role of ['researcher', 'advisor']) {
    await api('gates', role, attempt('x-' + role), 403);
    await api('claims', role, attempt('x-' + role), 403);
    await api('validations', role, { deployment: 'research' }, 403);
    await api('approvals', role, { id: 'x' }, 403);
    await api('approval-requests/decide', role, { id: 'x' }, 403);
    await api('assurance/profiles', role, { deployment: 'research' }, 403);
    await api('evidence', role, undefined, 403);
    await api('dashboard', role, undefined, 403);
  }
  await api('interpretability/experiments', 'advisor', { id: 'x' }, 403);
  await api('interpretability/reviews', 'researcher', { experimentId: 'x' }, 403);

  const experiment = (id, extra = {}) => ({ id, deployment: 'research', modelRef: 'm@1', method: 'activation-patching',
    methodVersion: '2.1', hypothesis: 'Refusal depends on a late-layer direction', intervention: 'Ablate the direction',
    controls: 'Random direction of equal norm', datasetDigest: digestAction('prompts'), codeDigest: digestAction('code@abc'),
    accessScope: 'activations', dataClassification: 'internal', ...extra });
  const result = (experimentId, extra = {}) => ({ experimentId, effect: 0.42, baseline: 0.03, uncertainty: 0.05, heldOut: true,
    replications: 3, fidelityMetric: 'logit-diff recovered', fidelityScore: 0.81, artifactDigest: digestAction('artifacts'),
    summary: 'Ablation reduced refusal on held-out prompts', ...extra });
  await api('interpretability/results', 'researcher', result('exp-1'), 404);
  await api('interpretability/experiments', 'researcher', experiment('exp-1', { accessScope: 'everything' }), 400);
  const registered = await api('interpretability/experiments', 'researcher', experiment('exp-1'));
  assert.equal(registered.state, 'registered');
  assert.equal((await api('interpretability/experiments', 'researcher', experiment('exp-1'))).registration_hash, registered.registration_hash);
  await api('interpretability/experiments', 'researcher', experiment('exp-1', { hypothesis: 'Changed after the fact' }), 409);
  await api('interpretability/reviews', 'verifier', { experimentId: 'exp-1', verdict: 'validated', note: 'early' }, 409);
  await api('interpretability/results', 'researcher', result('exp-1'));
  await api('interpretability/results', 'researcher', result('exp-1', { effect: 0.9 }), 409);

  await api('interpretability/experiments', 'researcher', experiment('exp-2'));
  await api('interpretability/results', 'researcher', result('exp-2', { replications: 1 }));
  await api('interpretability/reviews', 'verifier', { experimentId: 'exp-2', verdict: 'validated', note: 'n' }, 409);
  await api('interpretability/reviews', 'verifier', { experimentId: 'exp-2', verdict: 'inconclusive', note: 'Needs replication' });

  // Admission decisions are identical before and after a validated finding is linked.
  const before = await api('gates', 'ingest', attempt('before-finding'));
  assert.equal(before.reason, 'Fresh passing validation required: capability');
  const validation = await api('validations', 'verifier', { deployment: 'research', version: 1, check: 'capability',
    verdict: 'pass', evidence: 'eval run' });
  const elsewhere = await api('validations', 'verifier', { deployment: 'elsewhere', version: 1, check: 'capability',
    verdict: 'pass', evidence: 'eval run' });
  assert.equal((await api('interpretability/reviews', 'verifier', { experimentId: 'exp-1', verdict: 'validated',
    note: 'Replicated on held-out prompts' })).verdict, 'validated');
  await api('interpretability/links', 'verifier', { experimentId: 'exp-2', kind: 'validation', targetId: String(validation.id), note: 'n' }, 409);
  await api('interpretability/links', 'verifier', { experimentId: 'exp-1', kind: 'validation', targetId: String(elsewhere.id), note: 'n' }, 409);
  await api('interpretability/links', 'verifier', { experimentId: 'exp-1', kind: 'validation', targetId: String(validation.id),
    note: 'Mechanistic support for the refusal evaluation' });
  const allowed = await api('gates', 'ingest', attempt('after-finding'));
  assert.equal(allowed.decision, 'allow');
  // A validated finding alone never changes admission: only an operator-registered runtime probe can.
  const explanation = (await api('gates/after-finding/explanation', 'verifier')).explanation;
  assert.deepEqual(explanation.checks.filter(check => check.check.includes('interpret')),
    [{ check: 'interpretability_probe', outcome: 'pass' }]);
  assert.deepEqual(explanation.interpretability_probes, { issue: null, readings: [], fired: [], missing: [] });
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: true });
  assert.equal((await api('gates', 'ingest', attempt('paused'))).reason, 'Deployment paused');

  const listed = await api('interpretability/experiments?deployment=research', 'researcher');
  assert.deepEqual(listed.experiments.map(row => [row.id, row.verdict]).sort(), [['exp-1', 'validated'], ['exp-2', 'inconclusive']]);
  const intact = await api('interpretability/experiments/exp-1', 'operator');
  assert.equal(intact.integrity.ok, true);
  assert.equal(intact.links.length, 1);

  // Editing a stored result outside the API is detected and blocks further use.
  await api('interpretability/experiments', 'researcher', experiment('exp-3'));
  await api('interpretability/results', 'researcher', result('exp-3'));
  const raw = openRaw(database);
  raw.prepare("UPDATE interp_results SET effect = 0.99 WHERE experiment_id = 'exp-3'").run();
  raw.close();
  const tampered = await api('interpretability/experiments/exp-3', 'verifier');
  assert.deepEqual(tampered.integrity, { registration_intact: true, result_intact: false, preregistered: true, ok: false });
  await api('interpretability/reviews', 'verifier', { experimentId: 'exp-3', verdict: 'validated', note: 'n' }, 409);
  const journal = (await api('evidence', 'verifier')).entries.filter(entry => entry.kind.startsWith('interpretability.'));
  assert.deepEqual([...new Set(journal.map(entry => entry.actor))].sort(), ['researcher', 'verifier']);
});
