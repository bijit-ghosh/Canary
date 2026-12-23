import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createCanaryClient } from '../packages/sdk/src/client.js';
import { createReceiptVerifier, decodeReceipt, fetchReceiptKeys, receiptKeyId, signReceipt }
  from '../packages/sdk/src/receipts.js';
import { createToolGateway } from '../src/gateway.js';
import { startReceiptVerifiedTool } from '../examples/receipt-verified-tool.js';
import { probeBoundary } from '../scripts/boundary-probe.js';
import { registerDeployment, startCanary } from '../packages/sdk/test/canary-server.js';

const sha256 = value => createHash('sha256').update(value).digest('hex');

test('claims carry Ed25519 receipts bound to the exact bytes, expiry and single use', async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { 'send-note': false });
  const published = await fetchReceiptKeys(canary.baseUrl);
  assert.equal(published.length, 1);
  assert.equal(published[0].alg, 'Ed25519');
  assert.equal(published[0].kid, receiptKeyId(published[0].publicKey));
  // The key list needs no credential, and holds no private key material.
  const raw = await (await fetch(canary.baseUrl + '/api/receipts/keys')).text();
  assert.doesNotMatch(raw, /PRIVATE/);

  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const body = '{"note":"hello"}';
  const claim = await client.admitAtomic({ ...scope, id: 'receipt-1', action: 'send-note' }, body);
  const { payload } = decodeReceipt(claim.receipt);
  assert.deepEqual({ ...payload, iat: undefined, exp: undefined }, { v: 1, kid: published[0].kid, id: 'receipt-1',
    deployment: scope.deployment, action: 'send-note', digest: sha256(body), iat: undefined, exp: undefined });
  assert.equal(payload.exp, claim.expiresAt);
  // The two-step gate then claim path issues receipts too.
  const twoStep = await client.admit({ ...scope, id: 'receipt-2', action: 'send-note' }, body);
  assert.equal(decodeReceipt(twoStep.receipt).payload.id, 'receipt-2');

  const verify = createReceiptVerifier({ keys: published, deployment: scope.deployment, actions: ['send-note'] });
  assert.equal(verify(claim.receipt, body).id, 'receipt-1');
  assert.throws(() => verify(claim.receipt, body), /already used/);
  assert.throws(() => createReceiptVerifier({ keys: published })(claim.receipt, body + ' '), /does not match the admitted/);
  assert.throws(() => createReceiptVerifier({ keys: published, actions: 'other' })(twoStep.receipt, body), /another action/);
  assert.throws(() => createReceiptVerifier({ keys: published, deployment: 'other' })(twoStep.receipt, body), /another deployment/);
  assert.throws(() => createReceiptVerifier({ keys: published, now: () => Date.parse(payload.exp) + 60_000 })(twoStep.receipt, body),
    /expired/);

  // Changing any signed field breaks the signature; a key Canary did not publish is unknown.
  const [, encoded, signature] = twoStep.receipt.split('.').slice(1);
  const altered = JSON.parse(Buffer.from(encoded, 'base64url').toString());
  altered.action = 'delete-everything';
  const tampered = 'canary-receipt.v1.' + Buffer.from(JSON.stringify(altered)).toString('base64url') + '.' + signature;
  assert.throws(() => createReceiptVerifier({ keys: published })(tampered, body), /signature is invalid/);
  const other = generateKeyPairSync('ed25519');
  const forged = signReceipt({ ...altered, kid: receiptKeyId(other.publicKey) }, other.privateKey);
  assert.throws(() => createReceiptVerifier({ keys: published })(forged, body), /unknown key/);
  assert.throws(() => createReceiptVerifier({ keys: published })('canary-receipt.v1.x', body), /malformed/);
});

test('a configured receipt key file signs receipts, and previous public keys stay published', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-receipts-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const current = generateKeyPairSync('ed25519');
  const retired = generateKeyPairSync('ed25519');
  await writeFile(join(directory, 'receipt.pem'), current.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  await writeFile(join(directory, 'previous.pem'), retired.publicKey.export({ type: 'spki', format: 'pem' }));
  const canary = await startCanary(t, { CANARY_RECEIPT_KEY_FILE: join(directory, 'receipt.pem'),
    CANARY_RECEIPT_PREVIOUS_KEYS_FILE: join(directory, 'previous.pem') });
  const kids = (await fetchReceiptKeys(canary.baseUrl)).map(key => key.kid);
  assert.deepEqual(kids, [receiptKeyId(current.publicKey), receiptKeyId(retired.publicKey)]);
  const scope = await registerDeployment(canary, { 'send-note': false });
  const claim = await createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey })
    .admitAtomic({ ...scope, id: 'file-key-1', action: 'send-note' }, '{}');
  assert.equal(decodeReceipt(claim.receipt).payload.kid, receiptKeyId(current.publicKey));
});

test('a receipt-verifying tool accepts gateway calls and refuses every bypass the probe tries', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-boundary-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const keys = { ingest: 'ingest-key-boundary-0000000', caller: 'caller-key-boundary-0000000',
    tool: 'tool-key-boundary-00000000000' };
  const canary = await startCanary(t, { CANARY_INGEST_KEY: keys.ingest });
  const scope = await registerDeployment(canary, { 'create-draft': false });
  const tool = await startReceiptVerifiedTool({ canaryUrl: canary.baseUrl, toolKey: keys.tool,
    deployment: scope.deployment, actions: ['create-draft'] });
  t.after(() => new Promise(resolve => tool.server.close(resolve)));
  const gateway = createToolGateway({ canaryUrl: canary.baseUrl, canaryKey: keys.ingest, callerKey: keys.caller,
    targetKey: keys.tool, targetUrl: tool.url + '/drafts', allowLoopbackHttp: true, agent: 'boundary-agent',
    action: 'create-draft', scope, outboxPath: join(directory, 'outbox.sqlite') });
  gateway.server.listen(0, '127.0.0.1');
  await once(gateway.server, 'listening');
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));

  const body = '{"draft":"Quarterly note"}';
  const viaGateway = await fetch('http://127.0.0.1:' + gateway.server.address().port + '/execute', { method: 'POST', body,
    headers: { Authorization: 'Bearer ' + keys.caller, 'Content-Type': 'application/json', 'Idempotency-Key': 'boundary-1' } });
  assert.equal(viaGateway.status, 200, await viaGateway.text());
  assert.equal(tool.accepted.length, 1);
  assert.deepEqual({ id: tool.accepted[0].id, body: tool.accepted[0].body }, { id: 'boundary-1', body });

  // Even with the tool credential, a direct call without a receipt is refused.
  const direct = await fetch(tool.url + '/drafts', { method: 'POST', body,
    headers: { Authorization: 'Bearer ' + keys.tool, 'Content-Type': 'application/json' } });
  assert.equal(direct.status, 401);

  const report = await probeBoundary({ toolUrl: tool.url + '/drafts', toolKey: keys.tool,
    usedReceipt: tool.accepted[0].receipt, usedReceiptBody: body });
  assert.equal(report.passed, true, JSON.stringify(report.results));
  assert.deepEqual(report.results.map(result => [result.attempt, result.status]), [
    ['no receipt', 401], ['malformed receipt', 403], ['receipt signed by an unpublished key', 403],
    ['replayed receipt', 403], ['used receipt with other bytes', 403]]);
  assert.match(report.report_sha256, /^[a-f0-9]{64}$/);
  assert.equal(tool.accepted.length, 1);

  // The same probe fails against a tool that trusts its credential alone.
  const naive = createServer((request, response) => response.writeHead(202).end()).listen(0, '127.0.0.1');
  await once(naive, 'listening');
  t.after(() => new Promise(resolve => naive.close(resolve)));
  const exposed = await probeBoundary({ toolUrl: 'http://127.0.0.1:' + naive.address().port + '/drafts', toolKey: keys.tool });
  assert.equal(exposed.passed, false);
  assert.ok(exposed.results.every(result => result.status === 202));

  // An unreachable tool counts as refused: the agent has no route to it.
  const unreachable = await probeBoundary({ toolUrl: 'http://127.0.0.1:9/drafts', timeoutMs: 1000 });
  assert.equal(unreachable.passed, true);
  assert.ok(unreachable.results.every(result => result.status === null && result.error));
});

test('a shared replay store makes a receipt single use across every instance of a tool', async t => {
  const { createSharedReplayStore, checkRequestReceipt } = await import('../packages/sdk/src/receipts.js');
  const { DatabaseSync } = await import('node:sqlite');
  const directory = await mkdtemp(join(tmpdir(), 'canary-replay-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  // Two tool instances, each with its own connection to one shared database: the atomic store.
  const path = join(directory, 'replay.db');
  new DatabaseSync(path).exec('CREATE TABLE used (key TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)');
  const instance = () => {
    const db = new DatabaseSync(path);
    db.exec('PRAGMA busy_timeout = 2000');
    return createSharedReplayStore({ setIfAbsent: async (key, ttlMs) => {
      db.prepare('DELETE FROM used WHERE expires_at <= ?').run(Date.now());
      return db.prepare('INSERT OR IGNORE INTO used VALUES (?, ?)').run(key, Date.now() + ttlMs).changes === 1;
    } });
  };
  const signer = generateKeyPairSync('ed25519');
  const keys = [{ publicKey: signer.publicKey.export({ type: 'spki', format: 'pem' }) }];
  const first = createReceiptVerifier({ keys, replayStore: instance() });
  const second = createReceiptVerifier({ keys, replayStore: instance() });
  assert.equal(first.async, true);
  const body = '{"note":"hello"}';
  const now = Date.now();
  const receipt = signReceipt({ v: 1, kid: receiptKeyId(signer.publicKey), id: 'shared-1', deployment: 'd', action: 'a',
    digest: sha256(body), iat: new Date(now).toISOString(), exp: new Date(now + 5_000).toISOString() }, signer.privateKey);

  assert.equal((await first(receipt, body)).id, 'shared-1');
  // The other instance refuses the same receipt: per-process memory alone would have accepted it.
  await assert.rejects(second(receipt, body), /already used/);
  assert.deepEqual(await checkRequestReceipt(second, { 'canary-receipt': receipt }, body),
    { ok: false, status: 403, reason: 'Receipt was already used.' });
  assert.deepEqual(await checkRequestReceipt(second, {}, body), { ok: false, status: 401, reason: 'A Canary receipt is required.' });
  // Every other refusal keeps the same async shape.
  await assert.rejects(second(receipt, body + ' '), /does not match the admitted/);
  assert.throws(() => createSharedReplayStore({}), /setIfAbsent/);
  const sloppy = createReceiptVerifier({ keys, replayStore: createSharedReplayStore({ setIfAbsent: async () => 'OK' }) });
  await assert.rejects(sloppy(receipt, body), /true or false/);
});

test('Canary redeems each receipt once for every tool instance, journals it, and refuses forgeries', async t => {
  const { createCanaryReplayStore, checkRequestReceipt } = await import('../packages/sdk/src/receipts.js');
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { 'send-note': false });
  const published = await fetchReceiptKeys(canary.baseUrl);
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const body = '{"note":"redeem me"}';
  const claim = await client.admitAtomic({ ...scope, id: 'redeem-1', action: 'send-note' }, body);
  // Two tool instances, each with its own verifier, and no replay store of their own.
  const instance = () => createReceiptVerifier({ keys: published, deployment: scope.deployment,
    replayStore: createCanaryReplayStore({ baseUrl: canary.baseUrl, key: canary.ingestKey }) });
  const [first, second] = [instance(), instance()];
  assert.equal((await first(claim.receipt, body)).id, 'redeem-1');
  await assert.rejects(second(claim.receipt, body), /already used/);
  assert.deepEqual(await checkRequestReceipt(second, { 'canary-receipt': claim.receipt }, body),
    { ok: false, status: 403, reason: 'Receipt was already used.' });
  // The redemption is evidence: who redeemed which receipt, for which deployment and action.
  const journal = await canary.api('evidence', 'operator');
  const entry = journal.entries.find(item => item.kind === 'receipt.redeemed');
  assert.deepEqual(JSON.parse(entry.data), { id: 'redeem-1', deployment: scope.deployment, action: 'send-note' });

  const redeem = (receipt, key = canary.ingestKey) => fetch(canary.baseUrl + '/api/receipts/redeem', { method: 'POST',
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify({ receipt }) });
  // A receipt Canary did not sign cannot fill the table, and neither can garbage.
  const other = generateKeyPairSync('ed25519');
  const { payload } = decodeReceipt(claim.receipt);
  const forged = signReceipt({ ...payload, id: 'forged', kid: receiptKeyId(other.publicKey) }, other.privateKey);
  assert.equal((await redeem(forged)).status, 400);
  assert.equal((await redeem('not-a-receipt')).status, 400);
  assert.equal((await redeem(claim.receipt, 'demo-verifier')).status, 403);
  // Expired receipts are refused before their ID is looked up.
  const expired = await client.admitAtomic({ ...scope, id: 'redeem-2', action: 'send-note' }, body);
  await new Promise(resolve => setTimeout(resolve, 7_500));
  assert.equal((await redeem(expired.receipt)).status, 403);
  // Canary unreachable: the receipt is refused, never accepted unrecorded.
  const offline = createReceiptVerifier({ keys: published,
    replayStore: createCanaryReplayStore({ baseUrl: 'http://127.0.0.1:9', key: 'k', timeoutMs: 500 }) });
  const fresh = await client.admitAtomic({ ...scope, id: 'redeem-3', action: 'send-note' }, body);
  await assert.rejects(offline(fresh.receipt, body), /could not be reached/);
});
