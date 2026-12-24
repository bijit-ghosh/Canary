// The evidence export is sent in pages while Canary keeps admitting actions, and is verified as a stream.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer, get } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { test } from 'node:test';
import { exportEvidence, genesisHash, journalHash, readEvidence, verifyEvidence, verifyEvidenceStream } from '../src/evidence.js';

function chain(count, data = index => JSON.stringify({ index, note: 'quote " brace } bracket ] slash \\ é 漢 😀' })) {
  let previous = genesisHash;
  return Array.from({ length: count }, (_, index) => {
    const entry = { seq: index + 1, at: '2026-12-17T00:00:00.000Z', actor: 'operator', kind: 'control.configured',
      data: data(index), previous_hash: previous };
    previous = journalHash(entry);
    return { ...entry, hash: previous };
  });
}
function* split(text, size) {
  const bytes = Buffer.from(text);
  for (let start = 0; start < bytes.length; start += size) yield bytes.subarray(start, start + size);
}

test('a streamed read accepts the same exports as a whole read, wherever chunks are cut', async () => {
  const evidence = { format: 1, entries: chain(5) };
  const expected = verifyEvidence(evidence);
  const reversed = { entries: evidence.entries, format: 1 };
  for (const text of [JSON.stringify(evidence), JSON.stringify(evidence, null, 2) + '\n', JSON.stringify(reversed)]) {
    for (const size of [1, 7, 64, 1 << 20]) {
      assert.deepEqual(await Array.fromAsync(readEvidence(split(text, size))), evidence.entries);
      assert.deepEqual(await verifyEvidenceStream(split(text, size), expected.checkpoint), { ...expected, trustedThrough: 5 });
    }
  }
  for (const text of ['{"format":1,"entries":[]}', ' { "entries": [ ], "format": 1 } ']) {
    assert.equal((await verifyEvidenceStream(split(text, 3))).checkpoint, null);
  }
});

test('a streamed read refuses altered, cut and ambiguous exports', async () => {
  const entries = chain(4);
  const verify = (text, checkpoint) => verifyEvidenceStream(split(text, 50), checkpoint);
  const list = items => items.map(item => JSON.stringify(item)).join(',');
  const whole = JSON.stringify({ format: 1, entries });

  await assert.rejects(verify(whole.slice(0, -1)), /incomplete/);
  await assert.rejects(verify(whole.slice(0, whole.length >> 1)), /incomplete/);
  await assert.rejects(verify('{"format":1,"entries":[' + list(entries)), /incomplete/);
  await assert.rejects(verify(whole.replace('"index\\":2', '"index\\":9')), /Entry hash mismatch at entry 3/);
  await assert.rejects(verify(JSON.stringify({ format: 1, entries: entries.toSpliced(1, 1) })), /sequence at entry 2/);
  const { checkpoint } = verifyEvidence({ format: 1, entries });
  await assert.rejects(verify(JSON.stringify({ format: 1, entries: entries.slice(0, 3) }), checkpoint), /ends before/);
  await assert.rejects(verify('{"format":1,"entries":[]}', checkpoint), /ends before/);
  // JSON.parse keeps only the last duplicate key, so these would mean different things to different readers.
  for (const text of [
    '{"format":1,"entries":[' + list(entries.slice(0, 2)) + '],"entries":[' + list(entries.slice(2)) + ']}',
    '{"format":1,"entries":[' + list(entries) + '],"format":1}', '{"entries":[' + list(entries) + ']}',
    '{"format":2,"entries":[' + list(entries) + ']}', '{"format":1,"entries":[' + list(entries) + '],"note":"x"}',
    '{"format":1,"entries":[' + list(entries) + ',7]}', '{"format":1,"entries":[7,' + list(entries) + ']}',
    '{"format":1,"entries":[' + list(entries) + ',]}', '{"format":1,"entries":[' + list(entries).replace('},{', '}{') + ']}',
    '{"format":1,"entries":[' + list(entries) + ']}{}', '[' + list(entries) + ']', '{"format":1,"entries":[[]]}', 'null', '',
  ]) await assert.rejects(verify(text), /Expected a format 1|incomplete/, text.slice(0, 40));
});

test('an export ends at the entry that was last when it started and stays byte-identical', async () => {
  const db = new DatabaseSync(':memory:');
  db.exec(`CREATE TABLE journal (seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
    data TEXT NOT NULL, previous_hash TEXT NOT NULL, hash TEXT NOT NULL)`);
  const sql = statement => db.prepare(statement);
  assert.equal((await Array.fromAsync(exportEvidence(sql))).join(''), '{"format":1,"entries":[]}');

  const entries = chain(1001);
  const insert = entry => sql('INSERT INTO journal VALUES (?, ?, ?, ?, ?, ?, ?)').run(...Object.values(entry));
  entries.slice(0, 1000).forEach(insert);
  const parts = [];
  for await (const part of exportEvidence(sql)) {
    if (parts.length === 1) insert(entries[1000]);
    parts.push(part);
  }
  assert.ok(parts.length > 5, 'the journal is read in pages');
  assert.equal(parts.join(''), JSON.stringify({ format: 1, entries: entries.slice(0, 1000) }));
  db.close();
});

test('storage failing part way ends an export with an error, not a shorter file', async () => {
  const entries = chain(400);
  let pages = 0;
  const sql = statement => ({ get: () => ({ first: 1, last: 400 }), all: after => {
    if (++pages > 1) throw Object.assign(new Error('storage is gone'), { unavailable: true });
    return entries.slice(after, after + 200);
  } });
  const server = createServer((request, response) => {
    pipeline(Readable.from(exportEvidence(sql), { highWaterMark: 1 }), response).catch(() => {});
  }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const response = await fetch('http://127.0.0.1:' + server.address().port);
    await assert.rejects(response.text(), /terminated/);
  } finally {
    server.close();
  }
});

test('Canary admits actions while an export is waiting on a slow client', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const post = (route, role, body) => fetch(base + route, { method: 'POST',
    headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const scope = { deployment: 'support-demo', model: 'Example model', infrastructure: 'Example cloud',
    harness: 'Support automation', workflow: 'Customer support', tier: 'sandbox', action: 'classify_ticket' };
  // Enough journal to exceed the socket buffers between this client and the server.
  for (let index = 0; index < 100; index++) {
    await Promise.all(Array.from({ length: 10 }, (_, offset) => post('policies', 'operator', { ...scope,
      deployment: 'filler-' + index + '-' + offset, model: 'm'.repeat(120), infrastructure: 'i'.repeat(120),
      harness: 'h'.repeat(120), workflow: 'w'.repeat(120), maxAgeMinutes: 60, paused: false })));
  }
  const open = async () => {
    const request = get(base + 'evidence', { headers: { Authorization: 'Bearer demo-operator' } });
    const [response] = await once(request, 'response');
    return { request, response: response.pause() };
  };
  const before = await (await fetch(base + 'evidence/checkpoint', { headers: { Authorization: 'Bearer demo-operator' } })).json();
  const { response } = await open();
  assert.equal(response.statusCode, 200);
  assert.match(response.headers['content-disposition'], /canary-evidence\.json/);
  const admitted = await post('admissions', 'ingest', { ...scope, id: 'during-export', actionDigest: 'a'.repeat(64) });
  assert.equal(admitted.status, 201, 'an unread export must not hold up an admission');
  const result = await verifyEvidenceStream(response, before);
  assert.equal(result.entries, before.seq, 'entries recorded after the export started are left for the next one');

  // A client that gives up part way does not affect the next export.
  const abandoned = await open();
  abandoned.request.destroy();
  const next = await open();
  assert.ok((await verifyEvidenceStream(next.response, before)).entries > before.seq);
});
