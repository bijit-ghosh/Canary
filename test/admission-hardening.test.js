import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fetchReceiptKeys, receiptKeyId, signReceipt } from '../packages/sdk/src/receipts.js';
import { registerDeployment, startCanary } from '../packages/sdk/test/canary-server.js';
import { createToolGateway } from '../src/gateway.js';
import { openRaw, storageEnv } from './storage.js';

const sha256 = value => createHash('sha256').update(value).digest('hex');

test('the gateway refuses ambiguous tool arguments before admission, on every route', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-ambiguous-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const seen = [];
  // Stands in for both Canary and the tool: neither may hear about a refused request.
  const upstream = createServer((request, response) => { seen.push(request.url); response.writeHead(500).end('{}'); }).listen(0, '127.0.0.1');
  await once(upstream, 'listening');
  t.after(() => new Promise(resolve => upstream.close(resolve)));
  const url = 'http://127.0.0.1:' + upstream.address().port;
  const keys = { caller: 'caller-key-ambiguous-0000000', admin: 'admin-key-ambiguous-00000000' };
  const gateway = createToolGateway({ canaryUrl: url, canaryKey: 'ingest-key-ambiguous-0000000', callerKey: keys.caller,
    targetKey: 'tool-key-ambiguous-000000000', adminKey: keys.admin, targetUrl: url, allowLoopbackHttp: true, agent: 'agent',
    action: 'pay', scope: { deployment: 'd', model: 'm', infrastructure: 'i', harness: 'h', workflow: 'w', tier: 'sandbox' },
    outboxPath: join(directory, 'outbox.sqlite'), payloadRules: { maxStringLength: 8 } });
  gateway.server.listen(0, '127.0.0.1');
  await once(gateway.server, 'listening');
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));
  const send = async (path, body, key = keys.caller) => {
    const response = await fetch('http://127.0.0.1:' + gateway.server.address().port + path, { method: 'POST', body,
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json', 'Idempotency-Key': 'ambiguous-1' } });
    return { status: response.status, body: await response.json() };
  };
  const tool = (name, args) => send('/mcp', JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }));
  const review = { blastRadius: 'one payment', rollbackPlan: 'refund it' };

  for (const text of ['{"amount":1,"amount":900}', '{"amount":1,"\\u0061mount":900}', '{"to":[{"id":1,"id":2}]}']) {
    assert.deepEqual(await send('/execute', text), { status: 400, body: { error: 'Tool arguments repeat a property name.' } }, text);
    assert.equal((await send('/approval-requests', JSON.stringify({ actionJson: text, ...review }))).status, 400, text);
    assert.equal((await tool('canary_execute', { id: 'ambiguous-1', actionJson: text })).body.result.isError, true, text);
    assert.equal((await tool('canary_request_approval', { id: 'ambiguous-1', actionJson: text, ...review })).body.result.isError, true, text);
  }
  assert.equal((await send('/execute', '\ufeff{"amount":1}')).status, 400);
  // The lone surrogate survives JSON-RPC decoding but would be dispatched as different bytes.
  assert.equal((await tool('canary_execute', { id: 'ambiguous-1', actionJson: '{"to":"\ud800"}' })).body.result.isError, true);
  assert.equal((await send('/execute', '{"to":{"longer-than-eight":1}}')).status, 422);
  assert.equal((await send('/admin/reconcile', JSON.stringify({ note: 'x'.repeat(70_000) }), keys.admin)).status, 413);
  assert.deepEqual(seen, []);
  // Repeated names in different objects, and strings that look like structure, are ordinary arguments.
  await send('/execute', '{"a":{"a":1},"b":[{"a":1},{"a":2}],"c":"a\\":{","d":"a"}');
  assert.deepEqual(seen, ['/api/admissions']);
});

test('moving to a receipt key file stops trusting the key kept in the database', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-key-move-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const database = join(directory, 'canary.sqlite');
  const storage = storageEnv(t, database);
  const first = await startCanary(t, storage);
  const [generated] = await fetchReceiptKeys(first.baseUrl);
  const raw = openRaw(database);
  const leaked = raw.prepare('SELECT private_pem FROM receipt_keys').get().private_pem;
  raw.close();

  const current = generateKeyPairSync('ed25519');
  const keyFile = join(directory, 'receipt.pem');
  await writeFile(keyFile, current.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const second = await startCanary(t, { ...storage, CANARY_RECEIPT_KEY_FILE: keyFile });
  assert.deepEqual((await fetchReceiptKeys(second.baseUrl)).map(key => key.kid), [receiptKeyId(current.publicKey)]);
  // Whoever holds an old backup can no longer mint a receipt that Canary will redeem.
  const forged = signReceipt({ v: 1, kid: generated.kid, id: 'forged', deployment: 'd', action: 'a', digest: sha256('{}'),
    iat: new Date().toISOString(), exp: new Date(Date.now() + 5_000).toISOString() }, leaked);
  const redeemed = await fetch(second.baseUrl + '/api/receipts/redeem', { method: 'POST', body: JSON.stringify({ receipt: forged }),
    headers: { Authorization: 'Bearer ' + second.ingestKey, 'Content-Type': 'application/json' } });
  assert.equal(redeemed.status, 400);

  // The operator can still list it for a planned handover.
  const previous = join(directory, 'previous.pem');
  await writeFile(previous, createPublicKey(generated.publicKey).export({ type: 'spki', format: 'pem' }));
  const third = await startCanary(t, { ...storage, CANARY_RECEIPT_KEY_FILE: keyFile, CANARY_RECEIPT_PREVIOUS_KEYS_FILE: previous });
  assert.deepEqual((await fetchReceiptKeys(third.baseUrl)).map(key => key.kid), [receiptKeyId(current.publicKey), generated.kid]);
});

test('a redeemed receipt is journaled under the named credential that redeemed it', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-redeemer-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const key = 'named-tool-key-000000000000';
  const credentials = join(directory, 'credentials.json');
  await writeFile(credentials, JSON.stringify({ version: 1, principals: [{ id: 'mail-tool', role: 'ingest', keySha256: sha256(key),
    allow: ['POST /api/admissions', 'POST /api/receipts/redeem'] }] }));
  const canary = await startCanary(t, { CANARY_CREDENTIALS_FILE: credentials });
  const scope = await registerDeployment(canary, { 'send-note': false });
  const post = async (route, body) => (await fetch(canary.baseUrl + '/api/' + route, { method: 'POST', body: JSON.stringify(body),
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' } })).json();
  const { receipt } = await post('admissions', { ...scope, id: 'named-1', action: 'send-note', actionDigest: sha256('{}') });
  assert.equal((await post('receipts/redeem', { receipt })).redeemed, true);
  const { entries } = await canary.api('evidence', 'operator');
  assert.equal(entries.find(entry => entry.kind === 'receipt.redeemed').actor, 'ingest:mail-tool');
});
