import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evidenceMapping, exchangeAnchor } from '../src/audit-exchange.js';
import { genesisHash, journalHash, verifyEvidence } from '../src/evidence.js';

function exportWith(...kinds) {
  let previous = genesisHash;
  return { format: 1, entries: kinds.map((kind, index) => {
    const entry = { seq: index + 1, at: '2026-12-17T00:00:00.000Z', actor: 'operator',
      kind, data: '{"case":"private-data"}', previous_hash: previous };
    previous = journalHash(entry);
    return { ...entry, hash: previous };
  }) };
}

test('framework indexes reference verified records without exporting private details', () => {
  const evidence = exportWith('risk.opened', 'execution.claimed', 'finding.verified');
  const checkpoint = verifyEvidence(exportWith('risk.opened')).checkpoint;
  const eu = evidenceMapping(evidence, 'eu-ai-act', checkpoint);
  assert.equal(eu.verification.trustedThrough, 1);
  assert.equal(eu.basis, 'illustrative-evidence-index');
  assert.equal(eu.sections.find(section => section.reference === 'Article 12').records[0].seq, 2);
  const iso = evidenceMapping(evidence, 'iso-42001');
  assert.equal(iso.sections.find(section => section.reference === '10').records[0].seq, 3);
  const soc = evidenceMapping(evidence, 'soc2');
  assert.equal(soc.sections.find(section => section.reference === 'CC3').records[0].seq, 1);
  assert.ok(!JSON.stringify([eu, iso, soc]).includes('private-data'));
  assert.throws(() => evidenceMapping(evidence, 'unknown'), /Choose eu-ai-act/);
});

test('archive creates a conditional anchor, reads it back, and verifies a trusted prefix', async () => {
  const objects = new Map();
  const calls = [];
  const request = async (url, options) => {
    calls.push({ url: String(url), ...options });
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers.Authorization, 'Bearer test-secret');
    if (options.method === 'PUT') {
      assert.equal(options.headers['If-None-Match'], '*');
      if (objects.has(String(url))) return new Response(null, { status: 412 });
      objects.set(String(url), Buffer.from(options.body));
      return new Response(null, { status: 201 });
    }
    return new Response(objects.get(String(url)), { status: objects.has(String(url)) ? 200 : 404 });
  };
  const options = { instance: 'payments', endpoint: 'https://archive.example/team', token: 'test-secret', request };
  const initial = exportWith('risk.opened');
  const created = await exchangeAnchor(initial, { ...options, write: true });
  assert.equal(created.created, true);
  assert.equal(created.verified_through, 1);
  assert.equal(calls[0].url, 'https://archive.example/team/canary-anchor-v1/payments/1.json');
  assert.ok(!calls[0].body.toString().includes('private-data'));
  const replay = await exchangeAnchor(initial, { ...options, write: true });
  assert.equal(replay.created, false);
  const longer = exportWith('risk.opened', 'execution.claimed');
  const confirmed = await exchangeAnchor(longer, { ...options, sequence: 1 });
  assert.deepEqual(confirmed.anchor.checkpoint, created.anchor.checkpoint);
  assert.equal(calls.at(-1).method, 'GET');
  await assert.rejects(exchangeAnchor(exportWith('risk.reopened'), { ...options, write: true }),
    /does not match/);
  await assert.rejects(exchangeAnchor(longer, { ...options }), /Archive readback failed/);
  await assert.rejects(exchangeAnchor(initial, { ...options, endpoint: 'http://archive.example' }), /HTTPS/);
  await assert.rejects(exchangeAnchor(initial, {
    ...options, request: async () => new Response('x'.repeat(4097)),
  }), /anchor size limit/);
});
