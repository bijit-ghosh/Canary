import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { createToolGateway } from '../src/gateway.js';

test('gateway holds uncertain dispatches for reconciliation instead of reporting a guessed outcome', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-reconcile-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  let dispatched = 0;
  // The tool drops the connection after receiving the request: the effect may or may not have happened.
  const target = createServer((request, _response) => {
    dispatched += 1;
    request.socket.destroy();
  }).listen(0, '127.0.0.1');
  const delivered = [];
  const canary = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    response.setHeader('Content-Type', 'application/json');
    if (request.url === '/api/admissions') {
      response.writeHead(201).end(JSON.stringify({ event_id: body.id, action_digest: body.actionDigest,
        decision: 'allow', expires_at: new Date(Date.now() + 5000).toISOString() }));
    } else {
      delivered.push(body);
      response.writeHead(201).end('{}');
    }
  }).listen(0, '127.0.0.1');
  await Promise.all([once(target, 'listening'), once(canary, 'listening')]);
  t.after(() => Promise.all([target, canary].map(server => new Promise(resolve => server.close(resolve)))));
  const outboxPath = join(directory, 'outbox.sqlite');
  const config = { targetUrl: 'http://127.0.0.1:' + target.address().port, allowLoopbackHttp: true,
    canaryUrl: 'http://127.0.0.1:' + canary.address().port, scope: { deployment: 'reconcile',
      workflow: 'test', model: 'model', infrastructure: 'local', harness: 'test', tier: 'sandbox' },
    agent: 'agent', action: 'draft', outboxPath,
    callerKey: 'caller-key-0000000000000000', targetKey: 'tool-key-000000000000000000',
    canaryKey: 'ingest-key-0000000000000000', adminKey: 'admin-key-00000000000000000' };
  async function start() {
    const gateway = createToolGateway(config);
    gateway.server.listen(0, '127.0.0.1');
    await once(gateway.server, 'listening');
    return gateway;
  }

  let gateway = await start();
  const stop = server => server.listening ? new Promise(resolve => server.close(resolve)) : undefined;
  t.after(() => stop(gateway.server));
  const response = await fetch('http://127.0.0.1:' + gateway.server.address().port + '/execute', {
    method: 'POST', headers: { Authorization: 'Bearer ' + config.callerKey, 'Content-Type': 'application/json',
      'Idempotency-Key': 'transport-lost' }, body: '{"n":1}',
  });
  assert.equal(response.status, 502);
  await response.json();
  await gateway.flush();
  assert.equal(dispatched, 1);
  assert.equal(delivered.length, 0, 'an uncertain outcome must not be reported as failed or succeeded');
  assert.deepEqual(gateway.uncertain().map(entry => entry.id), ['transport-lost']);
  assert.throws(() => gateway.resolve('transport-lost', 'unknown', 'note'), /succeeded or failed/);
  assert.throws(() => gateway.resolve('missing', 'failed', 'note'), /No uncertain attempt/);
  await stop(gateway.server);

  // Simulate a crash between persisting intent and dispatch completing.
  const raw = new DatabaseSync(outboxPath);
  raw.prepare("INSERT INTO tool_outbox (id, payload, state) VALUES (?, ?, 'dispatching')")
    .run('crashed', JSON.stringify({ id: 'crashed', deployment: 'reconcile', action: 'draft' }));
  raw.close();

  gateway = await start();
  await gateway.flush();
  assert.deepEqual(gateway.uncertain().map(entry => entry.id).sort(), ['crashed', 'transport-lost']);
  assert.equal(delivered.length, 0);

  const admin = (path, key, body) => fetch('http://127.0.0.1:' + gateway.server.address().port + path, {
    method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body) });
  assert.equal((await admin('/admin/outbox', config.callerKey)).status, 401);
  const outbox = await (await admin('/admin/outbox', config.adminKey)).json();
  assert.deepEqual(outbox.uncertain.map(entry => entry.id).sort(), ['crashed', 'transport-lost']);
  assert.equal(outbox.dispatching, 0);
  assert.equal((await admin('/admin/reconcile', config.adminKey, { id: 'transport-lost', outcome: 'maybe', note: 'x' })).status, 400);
  assert.equal((await admin('/admin/reconcile', config.adminKey, { id: 'nope', outcome: 'failed', note: 'x' })).status, 404);
  const settled = await admin('/admin/reconcile', config.adminKey,
    { id: 'transport-lost', outcome: 'succeeded', note: 'Tool ledger shows idempotency key transport-lost applied once' });
  assert.equal(settled.status, 200);
  await gateway.flush();
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].id, 'transport-lost');
  assert.equal(delivered[0].outcome, 'succeeded');
  assert.deepEqual(gateway.uncertain().map(entry => entry.id), ['crashed']);
  assert.equal(dispatched, 1, 'reconciliation never re-dispatches');
});
