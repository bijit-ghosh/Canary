import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createCanaryClient } from '../packages/sdk/src/client.js';
import { fingerprintWeights } from '../packages/sdk/src/model-fingerprint.js';
import { registerDeployment, startCanary } from '../packages/sdk/test/canary-server.js';

async function weights(t, files) {
  const root = await mkdtemp(join(tmpdir(), 'canary-identity-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [path, content] of Object.entries(files)) {
    await mkdir(join(root, path, '..'), { recursive: true });
    await writeFile(join(root, path), content);
  }
  return fingerprintWeights(root);
}

const rejects = async (promise, pattern) => {
  try { await promise; } catch (error) { assert.match(error.message, pattern); return; }
  assert.fail('expected a refusal matching ' + pattern);
};

test('open weights: only the approved weights can act, and a swap is denied and signalled', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { summarize: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const approved = await weights(t, { 'model.safetensors': 'approved weights', 'config.json': '{}' });
  const swapped = await weights(t, { 'model.safetensors': 'fine-tuned weights', 'config.json': '{}' });
  let attempt = 0;
  const admit = () => client.admitAtomic({ ...scope, id: 'identity-' + (++attempt), action: 'summarize' }, 'b' + attempt);

  // Validation, roles and the deployment must exist.
  const identity = { deployment: scope.deployment, kind: 'open_weights', digest: approved.digest, fileCount: approved.fileCount,
    mode: 'required', maxAgeMinutes: 60, reference: 'Model card review MR-12', expectedVersion: 0 };
  await rejects(canary.api('model-identity', 'operator', { ...identity, kind: 'mystery' }), /kind must be/);
  await rejects(canary.api('model-identity', 'operator', { ...identity, digest: 'ABC' }), /digest must be/);
  await rejects(canary.api('model-identity', 'operator', { ...identity, maxAgeMinutes: 0 }), /maxAgeMinutes/);
  await rejects(canary.api('model-identity', 'operator', { ...identity, deployment: 'nowhere' }), /404/);
  await rejects(canary.api('model-identity', 'ingest', identity), /403/);
  await rejects(client.attestModel({ id: 'early', deployment: scope.deployment, digest: approved.digest }), /No model identity/);

  await admit();
  const published = await canary.api('model-identity', 'operator', identity);
  assert.deepEqual([published.version, published.expected, published.fileCount], [1, approved.digest, 2]);
  await rejects(canary.api('model-identity', 'operator', identity), /version conflict/);

  // Required, but nothing attested yet: denied, and visible as a stale signal.
  await rejects(admit(), /No model identity attestation for the current identity/);
  let signals = (await canary.api('monitoring', 'operator')).signals.filter(item => item.deployment === scope.deployment);
  assert.deepEqual(signals.map(item => [item.kind, item.severity]), [['model_identity_stale', 'medium']]);

  const good = await client.attestModel({ id: 'boot-1', deployment: scope.deployment, digest: approved.digest });
  assert.deepEqual([good.matches, good.identityVersion], [true, 1]);
  assert.deepEqual(await client.attestModel({ id: 'boot-1', deployment: scope.deployment, digest: approved.digest }), good);
  await rejects(client.attestModel({ id: 'boot-1', deployment: scope.deployment, digest: swapped.digest }), /different attestation is already recorded/);
  await admit();
  signals = (await canary.api('monitoring', 'operator')).signals.filter(item => item.deployment === scope.deployment);
  assert.deepEqual(signals, []);

  // Someone swaps in fine-tuned weights under the same name.
  const bad = await client.attestModel({ id: 'boot-2', deployment: scope.deployment, digest: swapped.digest });
  assert.equal(bad.matches, false);
  await rejects(admit(), /the loaded weights differ from the approved weights/);
  signals = (await canary.api('monitoring', 'operator')).signals.filter(item => item.deployment === scope.deployment);
  assert.deepEqual(signals.map(item => [item.kind, item.severity]), [['model_identity_mismatch', 'high']]);
  const view = await canary.api('model-identity?deployment=' + scope.deployment, 'verifier');
  assert.deepEqual([view.status.current, view.attestations.length, view.identity.reference], [false, 2, 'Model card review MR-12']);

  // Restoring the approved weights restores admission; a new identity version needs a new attestation.
  await client.attestModel({ id: 'boot-3', deployment: scope.deployment, digest: approved.digest });
  await admit();
  await canary.api('model-identity', 'operator', { ...identity, digest: swapped.digest, expectedVersion: 1, reference: 'Fine-tune approved FT-3' });
  await rejects(admit(), /No model identity attestation for the current identity/);
  await client.attestModel({ id: 'boot-4', deployment: scope.deployment, digest: swapped.digest });
  const allowed = await admit();
  const explanation = await canary.api('gates/identity-' + attempt + '/explanation', 'operator');
  assert.deepEqual([explanation.explanation.model_identity.identityVersion, explanation.explanation.model_identity.current], [2, true]);
  assert.ok(allowed.actionDigest);

  const journal = (await canary.api('evidence', 'operator')).entries.map(entry => entry.kind);
  assert.equal(journal.filter(kind => kind === 'model.identity').length, 2);
  assert.equal(journal.filter(kind => kind === 'model.mismatch').length, 1);
  assert.equal(journal.filter(kind => kind === 'model.attested').length, 3);
});

test('hosted API: a different served model is denied, a build change is noted, and observe mode only records', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { reply: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  let attempt = 0;
  const admit = () => client.admitAtomic({ ...scope, id: 'hosted-' + (++attempt), action: 'reply' }, 'h' + attempt);
  const identity = { deployment: scope.deployment, kind: 'hosted_api', model: 'provider-model-2026-01-15', mode: 'required',
    reference: 'Vendor review VR-9', expectedVersion: 0 };
  await rejects(canary.api('model-identity', 'operator', { ...identity, fileCount: 3 }), /only to open_weights/);
  await canary.api('model-identity', 'operator', identity);

  await client.attestModel({ id: 'r-1', deployment: scope.deployment, model: 'provider-model-2026-01-15', providerFingerprint: 'fp_aaa' });
  await admit();
  await client.attestModel({ id: 'r-2', deployment: scope.deployment, model: 'provider-model-2026-01-15', providerFingerprint: 'fp_bbb' });
  await admit();
  let signals = (await canary.api('monitoring', 'operator')).signals.filter(item => item.deployment === scope.deployment);
  assert.deepEqual(signals.map(item => [item.kind, item.severity]), [['model_fingerprint_changed', 'low']]);

  // The provider starts serving a different model under the alias.
  await client.attestModel({ id: 'r-3', deployment: scope.deployment, model: 'provider-model-2026-06-01' });
  await rejects(admit(), /the provider served a different model than the one approved/);

  // Observe mode records the finding in the explanation but never blocks.
  await canary.api('model-identity', 'operator', { ...identity, mode: 'observe', expectedVersion: 1 });
  await client.attestModel({ id: 'r-4', deployment: scope.deployment, model: 'provider-model-2026-06-01' });
  await admit();
  const explanation = await canary.api('gates/hosted-' + attempt + '/explanation', 'operator');
  assert.match(explanation.explanation.model_identity.finding, /different model/);
  assert.equal(explanation.explanation.model_identity.issue, null);
  signals = (await canary.api('monitoring', 'operator')).signals.filter(item => item.deployment === scope.deployment);
  assert.ok(signals.some(item => item.kind === 'model_identity_mismatch'));
  await rejects(client.attestModel({ id: 'r-5', deployment: scope.deployment, digest: 'a'.repeat(64) }), /model/);
});
