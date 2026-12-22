import assert from 'node:assert/strict';
import { existsSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import { applyPack, evidenceMap, loadPack, planRequirements } from '../scripts/compliance-pack.js';
import { startCanary } from '../packages/sdk/test/canary-server.js';

const packs = readdirSync(new URL('../compliance/packs/', import.meta.url)).filter(name => name.endsWith('.json'))
  .map(name => 'compliance/packs/' + name);

test('every compliance pack is valid, links existing docs and states its limits', () => {
  assert.ok(packs.length >= 2);
  for (const path of packs) {
    const pack = loadPack(path);
    assert.match(pack.source, /^https:\/\//);
    assert.match(pack.disclaimer, /not|does not/i);
    for (const requirement of pack.requirements) {
      for (const doc of requirement.docs) assert.ok(existsSync(doc), path + ' links missing ' + doc);
    }
    const markdown = evidenceMap(pack);
    assert.ok(markdown.includes(pack.disclaimer));
    assert.ok(markdown.includes('Outside Canary:'));
  }
  assert.throws(() => planRequirements(loadPack(packs[0]), { deployment: 'd', actions: [], owner: 'o' }), /at least one action/);
});

test('applying a pack publishes one mapping per requirement and action, idempotently', async t => {
  const canary = await startCanary(t);
  const scope = { deployment: 'pack-demo', model: 'm@1', infrastructure: 'i', harness: 'h', workflow: 'w', tier: 'sandbox' };
  await canary.api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  for (const action of ['issue_refund', 'send_email']) await canary.api('controls', 'operator', { action, requireApproval: false });
  const pack = loadPack('compliance/packs/eu-ai-act.json');
  const target = { baseUrl: canary.baseUrl, key: 'demo-operator', deployment: 'pack-demo',
    actions: ['issue_refund', 'send_email'], owner: 'AI governance' };
  const first = await applyPack(pack, target);
  assert.equal(first.length, pack.requirements.length * 2);
  assert.ok(first.every(result => result.version === 1));
  const second = await applyPack(pack, target);
  assert.deepEqual(second, first, 'reapplying an unchanged pack keeps versions');
  const register = await canary.api('compliance/requirements', 'verifier');
  const mapped = register.requirements.filter(row => row.framework === 'EU AI Act' && row.deployment === 'pack-demo');
  assert.equal(mapped.length, first.length);
  await assert.rejects(applyPack(pack, { ...target, actions: ['unregistered_action'] }), /refused with 409/);
  await assert.rejects(applyPack(pack, { ...target, key: 'demo-ingest' }), /refused with 403/);
});
