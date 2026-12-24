// Randomized checks of the admission boundary against a local Canary and gateway. Each run is seeded, so a
// failure prints the seed that reproduces it. CANARY_FUZZ_ROUNDS and CANARY_FUZZ_SEED widen a local run.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer, request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createReceiptVerifier, fetchReceiptKeys } from '../packages/sdk/src/receipts.js';
import { startCanary } from '../packages/sdk/test/canary-server.js';
import { journalHash } from '../src/evidence.js';
import { createToolGateway } from '../src/gateway.js';

const rounds = Number(process.env.CANARY_FUZZ_ROUNDS ?? 300);
const seed = Number(process.env.CANARY_FUZZ_SEED ?? 20261224);
const sha256 = value => createHash('sha256').update(value).digest('hex');

// mulberry32: a small deterministic generator, so a seed replays the same inputs.
function generator(start) {
  let state = start >>> 0;
  const random = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = Math.imul(state ^ (state >>> 15), 1 | state);
    value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
  return { chance: odds => random() < odds, pick: list => list[Math.floor(random() * list.length)] };
}

const oddities = [null, undefined, '', ' ', 0, 1, true, [], {}, ['a'], { $ne: null }, '*', '%', "' OR 1=1 --",
  '\n', '\t', '\u0007', '\u200b', '\u202e', '\ufeff', '\u{1f600}'.repeat(30), 'é', 'e\u0301', '../..', '__proto__', 'constructor',
  'x'.repeat(120), 'x'.repeat(121)];

async function setUp(t) {
  const canary = await startCanary(t, { CANARY_INGEST_KEY: 'ingest-key-fuzz-0000000000' });
  const scope = name => ({ deployment: name, model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' });
  for (const name of ['low', 'high']) {
    await canary.api('policies', 'operator', { ...scope(name), maxAgeMinutes: 60, paused: false });
    await canary.api('validations', 'verifier', { deployment: name, version: 1, check: 'capability', verdict: 'pass', evidence: 'fuzz' });
  }
  await canary.api('controls', 'operator', { action: 'read', requireApproval: false });
  await canary.api('controls', 'operator', { action: 'refund', requireApproval: true });
  return { canary, scope };
}

test('fuzzed gates, claims and admissions never widen, repeat or misattribute an authorization', async t => {
  const { canary, scope } = await setUp(t);
  const verify = createReceiptVerifier({ keys: await fetchReceiptKeys(canary.baseUrl) });
  const { chance, pick } = generator(seed);
  const context = 'CANARY_FUZZ_SEED=' + seed;
  const call = async (route, body) => {
    const response = await fetch(canary.baseUrl + '/api/' + route, { method: 'POST', body: JSON.stringify(body),
      headers: { Authorization: 'Bearer ' + canary.ingestKey, 'Content-Type': 'application/json' } });
    return { status: response.status, body: await response.json() };
  };
  const ids = ['a', 'a ', 'A', 'a\u200b', 'b', 'b\n', 'ab'];
  const bytes = ['{"n":1}', '{"n":2}', '{ "n":1}'];
  const gated = new Map();
  const claimed = new Map();
  let allowed = 0;

  for (let round = 0; round < rounds; round += 1) {
    const action = pick(['read', 'read', 'refund']);
    const text = pick(bytes);
    const attempt = { ...scope(pick(['low', 'high'])), id: chance(0.6) ? pick(ids) : 'n-' + round, action, actionDigest: sha256(text) };
    if (chance(0.35)) attempt[pick([...Object.keys(attempt), 'approvalRef', 'runId', 'intent'])] = pick(oddities);
    const route = pick(['gates', 'claims', 'admissions']);
    const result = await call(route, attempt);
    const note = context + ' round ' + round + ' ' + route + ' ' + JSON.stringify(attempt) + ' -> ' + JSON.stringify(result);
    assert.ok([200, 201, 400, 409].includes(result.status), note);
    const id = typeof attempt.id === 'string' ? attempt.id.trim() : null;
    if (route !== 'claims' && result.status < 400) {
      assert.ok(!gated.has(id), 'an attempt ID was gated twice: ' + note);
      gated.set(id, { ...attempt, allowed: result.body.decision === 'allow' });
    } else if (route === 'admissions' && result.body.decision === 'deny') gated.set(id, { ...attempt, allowed: false });
    if (result.status !== 201) continue;

    allowed += 1;
    const gate = gated.get(id);
    assert.ok(gate?.allowed && !claimed.has(id), 'a claim without a fresh allowed gate: ' + note);
    assert.equal(gate.action.trim(), 'read', 'an unapproved action was admitted: ' + note);
    claimed.set(id, true);
    // The signed receipt names what was gated, not anything the claim request said.
    const receipt = verify(result.body.receipt, text);
    assert.deepEqual([receipt.id, receipt.deployment, receipt.action, receipt.digest],
      [id, gate.deployment.trim(), gate.action.trim(), gate.actionDigest], note);
    assert.ok(Date.parse(receipt.exp) - Date.parse(receipt.iat) <= 5_000, note);
  }
  assert.ok(allowed > rounds / 20, 'the fuzzer must exercise the allowed path');

  const { entries } = await canary.api('evidence', 'verifier');
  assert.equal(entries.filter(entry => entry.kind === 'execution.claimed').length, claimed.size);
  let previous = entries[0].previous_hash;
  for (const entry of entries) {
    assert.equal(entry.previous_hash, previous);
    assert.equal(journalHash(entry), entry.hash);
    previous = entry.hash;
  }
});

test('mutated receipts and credentials are refused', async t => {
  const { canary, scope } = await setUp(t);
  const { chance, pick } = generator(seed + 1);
  const post = (route, body, authorization) => fetch(canary.baseUrl + '/api/' + route, { method: 'POST', body: JSON.stringify(body),
    headers: { ...(authorization === undefined ? {} : { Authorization: authorization }), 'Content-Type': 'application/json' } });
  const admitted = await (await post('admissions', { ...scope('low'), id: 'mutate', action: 'read', actionDigest: sha256('{}') },
    'Bearer ' + canary.ingestKey)).json();
  const alphabet = [...'ABCxyz019-_.=+/ '];
  const mutate = text => {
    const at = Math.floor(text.length * pick([0, 0.1, 0.3, 0.5, 0.7, 0.9, 0.99]));
    const part = pick(['', pick(alphabet), pick(alphabet) + pick(alphabet)]);
    return text.slice(0, at) + part + text.slice(at + (chance(0.7) ? 1 : 0));
  };
  const keys = await fetchReceiptKeys(canary.baseUrl);
  // The last base64url character of a signature carries unused bits, so compare decoded bytes, not text.
  const meaning = receipt => receipt.split('.').slice(0, 3).join('.') + Buffer.from(receipt.split('.')[3] ?? '', 'base64url').toString('hex');
  for (let round = 0; round < rounds; round += 1) {
    const receipt = mutate(admitted.receipt);
    if (meaning(receipt) === meaning(admitted.receipt) && receipt.split('.').length === 4) continue;
    assert.throws(() => createReceiptVerifier({ keys })(receipt, '{}'), { name: 'ReceiptError' }, receipt);
    if (round % 10) continue;
    assert.equal((await post('receipts/redeem', { receipt }, 'Bearer ' + canary.ingestKey)).status, 400, receipt);
  }
  // Few enough wrong keys to stay below the failed-sign-in throttle, which would mask the answer.
  for (const authorization of [undefined, 'Bearer', 'Bearer ', 'Basic ' + canary.ingestKey, canary.ingestKey,
    'Bearer ' + canary.ingestKey.slice(0, -1), 'Bearer ' + canary.ingestKey + 'x', 'Bearer ' + canary.ingestKey.toUpperCase(),
    'Bearer ' + canary.ingestKey + ', Bearer ' + canary.ingestKey, 'Bearer ' + sha256(canary.ingestKey)]) {
    assert.equal((await post('claims', { id: 'mutate', actionDigest: sha256('{}') }, authorization)).status, 401, String(authorization));
  }
});

test('fuzzed gateway requests dispatch only well-formed admitted bytes, once', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-fuzz-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const { canary, scope } = await setUp(t);
  const received = [];
  const tool = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    received.push({ id: request.headers['idempotency-key'], body: Buffer.concat(chunks), receipt: request.headers['canary-receipt'] });
    response.writeHead(202).end();
  }).listen(0, '127.0.0.1');
  await once(tool, 'listening');
  t.after(() => new Promise(resolve => tool.close(resolve)));
  const callerKey = 'caller-key-fuzz-000000000000';
  const gateway = createToolGateway({ canaryUrl: canary.baseUrl, canaryKey: canary.ingestKey, callerKey,
    targetKey: 'tool-key-fuzz-00000000000000', targetUrl: 'http://127.0.0.1:' + tool.address().port, allowLoopbackHttp: true,
    agent: 'fuzz', action: 'read', scope: scope('low'), outboxPath: join(directory, 'outbox.sqlite'),
    payloadRules: { allowedKeys: ['n', 'o'], maxStringLength: 8, maxDepth: 4 } });
  gateway.server.listen(0, '127.0.0.1');
  await once(gateway.server, 'listening');
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));

  // Raw HTTP, because fetch normalizes or refuses some of the headers and bytes worth trying.
  const send = (headers, body, path = '/execute') => new Promise((resolve, reject) => {
    const request = httpRequest({ host: '127.0.0.1', port: gateway.server.address().port, path, method: 'POST',
      headers: { Authorization: 'Bearer ' + callerKey, 'Content-Type': 'application/json', ...headers } }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString() }));
    });
    request.on('error', reject);
    request.end(body);
  });
  const { chance, pick } = generator(seed + 2);
  const good = ['{}', '{"n":1}', '{ "n" : "ok" }', '{"o":{"n":[1]}}', '{"n":"\\u00e9"}', '{"n":[{"o":1},{"o":2}]}'];
  const bad = ['', 'null', '[]', '1', '"x"', '{', '{"n":1}}', '{"z":1}', '{"n":"123456789"}', '{"n":[[[1]]]}',
    '{"n":"123456789","n":1}', '{"z":1,"z":2}', '{"n":1,"n":2}', '{"n":1,"\\u006e":2}', '{"o":{"n":1,"n":2}}',
    '{"o":[{"n":1,"n":2}]}', '{"o":{"a-long-property-name":1}}', '\ufeff{"n":1}', Buffer.from([0x7b, 0x22, 0x6e, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d])];
  const accepted = new Map();
  for (let round = 0; round < rounds; round += 1) {
    const valid = chance(0.5);
    const body = pick(valid ? good : bad);
    const id = chance(0.8) ? 'g-' + round : 'g-' + (round - 1);
    const mcp = typeof body === 'string' && chance(0.3);
    const result = mcp ? await send({}, JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'canary_execute', arguments: { id, actionJson: body } } }), '/mcp') : await send({ 'Idempotency-Key': id }, body);
    const forwarded = result.status === 200 && !(mcp && JSON.parse(result.body).result?.isError);
    const note = 'CANARY_FUZZ_SEED=' + seed + ' round ' + round + (mcp ? ' mcp ' : ' ') + id + ' ' + JSON.stringify(String(body)) + ' -> ' + result.status + ' ' + result.body;
    assert.equal(forwarded, valid && !accepted.has(id), note);
    if (forwarded) accepted.set(id, body);
  }
  for (const headers of [{ 'Idempotency-Key': ['h-1', 'h-2'] }, { 'Idempotency-Key': 'h 1' }, { 'Idempotency-Key': 'x'.repeat(121) },
    { 'Idempotency-Key': 'h-3', 'Content-Encoding': 'gzip' }, { 'Idempotency-Key': 'h-4', 'Content-Type': 'text/plain' },
    { 'Idempotency-Key': 'h-5', Authorization: 'Bearer ' + canary.ingestKey }, { 'Idempotency-Key': 'h-6', 'Canary-Run': 'missing' }]) {
    assert.ok((await send(headers, '{}')).status >= 400, JSON.stringify(headers));
  }
  const verify = createReceiptVerifier({ keys: await fetchReceiptKeys(canary.baseUrl), deployment: 'low', actions: 'read', clockSkewMs: 600_000 });
  assert.deepEqual(received.map(call => [call.id, call.body.toString()]), [...accepted]);
  for (const call of received) assert.equal(verify(call.receipt, call.body).id, call.id);
});
