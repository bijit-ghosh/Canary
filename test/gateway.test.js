import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createToolGateway } from '../src/gateway.js';

test('gateway keeps tool credentials server-side and dispatches only freshly claimed bytes', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-gateway-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const keys = { caller: 'caller-key-0000000000000000', tool: 'tool-key-000000000000000000',
    ingest: 'ingest-key-0000000000000000', operator: 'operator-key-00000000000000',
    verifier: 'verifier-key-00000000000000' };
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', PORT: '0', HOST: '127.0.0.1',
    CANARY_INGEST_KEY: keys.ingest, CANARY_OPERATOR_KEY: keys.operator, CANARY_VERIFIER_KEY: keys.verifier });
  const { server: canary } = await import('../src/server.js');
  if (!canary.listening) await once(canary, 'listening');
  t.after(() => new Promise(resolve => canary.close(resolve)));
  const canaryUrl = 'http://127.0.0.1:' + canary.address().port;
  async function setup(route, role, body) {
    const response = await fetch(canaryUrl + '/api/' + route, { method: 'POST',
      headers: { Authorization: 'Bearer ' + keys[role], 'Content-Type': 'application/json' },
      body: JSON.stringify(body) });
    assert.equal(response.status, 200, await response.text());
  }
  const scope = { deployment: 'gateway-test', workflow: 'support', model: 'test@1',
    infrastructure: 'local', harness: 'gateway', tier: 'sandbox' };
  await setup('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await setup('controls', 'operator', { action: 'create-draft', requireApproval: false });
  const received = [];
  const tool = createServer(async (request, response) => {
    if (request.headers.authorization !== 'Bearer ' + keys.tool) {
      response.writeHead(401).end();
      return;
    }
    const parts = [];
    for await (const chunk of request) parts.push(chunk);
    received.push({ body: Buffer.concat(parts).toString(), id: request.headers['idempotency-key'], url: request.url });
    response.writeHead(202).end();
  }).listen(0, '127.0.0.1');
  await once(tool, 'listening');
  t.after(() => new Promise(resolve => tool.close(resolve)));
  const gateway = createToolGateway({ canaryUrl, canaryKey: keys.ingest, callerKey: keys.caller, targetKey: keys.tool,
    targetUrl: 'http://127.0.0.1:' + tool.address().port + '/fixed', allowLoopbackHttp: true,
    agent: 'gateway-agent', action: 'create-draft', scope, outboxPath: join(directory, 'outbox.sqlite') });
  gateway.server.listen(0, '127.0.0.1');
  await once(gateway.server, 'listening');
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));

  const body = '{ "note": "hello", "url": "/ignored" }';
  const send = (id, key = keys.caller, path = '/execute') => fetch(
    'http://127.0.0.1:' + gateway.server.address().port + path, {
      method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json',
        'Idempotency-Key': id }, body,
    });
  assert.equal((await send('bad-key', keys.ingest)).status, 401);
  assert.equal((await send('alternate', keys.caller, '/alternate')).status, 404);
  assert.equal((await send('unvalidated')).status, 409);
  assert.equal(received.length, 0);
  await setup('validations', 'verifier', { deployment: scope.deployment, version: 1,
    check: 'capability', verdict: 'pass', evidence: 'synthetic evaluator' });
  assert.equal((await send('authorized')).status, 200);
  assert.equal((await send('authorized')).status, 409);
  assert.deepEqual(received, [{ body, id: 'authorized', url: '/fixed' }]);
  await gateway.flush();
  const audit = await fetch(canaryUrl + '/api/evidence', { headers: { Authorization: 'Bearer ' + keys.verifier } });
  const journal = await audit.json();
  assert.ok(journal.entries.some(entry => entry.kind === 'event.assessed' && JSON.parse(entry.data).id === 'authorized'));
});

test('gateway restart drains a durable outcome without repeating dispatch', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-outbox-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const target = createServer((_request, response) => {
    dispatched += 1;
    response.writeHead(202).end();
  }).listen(0, '127.0.0.1');
  let dispatched = 0;
  let available = false;
  const delivered = [];
  const canary = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString());
    response.setHeader('Content-Type', 'application/json');
    if (request.url === '/api/admissions') {
      response.writeHead(201).end(JSON.stringify({ event_id: body.id, action_digest: body.actionDigest,
        decision: 'allow', expires_at: new Date(Date.now() + 5000).toISOString() }));
    } else if (!available) {
      response.writeHead(503).end('{}');
    } else {
      delivered.push(body);
      response.writeHead(201).end('{}');
    }
  }).listen(0, '127.0.0.1');
  await Promise.all([once(target, 'listening'), once(canary, 'listening')]);
  t.after(() => Promise.all([target, canary].map(server => new Promise(resolve => server.close(resolve)))));
  const config = { targetUrl: 'http://127.0.0.1:' + target.address().port, allowLoopbackHttp: true,
    canaryUrl: 'http://127.0.0.1:' + canary.address().port, scope: { deployment: 'outbox',
      workflow: 'test', model: 'model', infrastructure: 'local', harness: 'test', tier: 'sandbox' },
    agent: 'agent', action: 'draft', outboxPath: join(directory, 'outbox.sqlite'),
    callerKey: 'caller-key-0000000000000000', targetKey: 'tool-key-000000000000000000',
    canaryKey: 'ingest-key-0000000000000000' };
  async function start() {
    const gateway = createToolGateway(config);
    gateway.server.listen(0, '127.0.0.1');
    await once(gateway.server, 'listening');
    return gateway;
  }
  let gateway = await start();
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));
  const response = await fetch('http://127.0.0.1:' + gateway.server.address().port + '/execute', {
    method: 'POST', headers: { Authorization: 'Bearer ' + config.callerKey, 'Content-Type': 'application/json',
      'Idempotency-Key': 'durable-attempt' }, body: '{}',
  });
  assert.equal(response.status, 200);
  await response.json();
  await gateway.flush();
  assert.equal(delivered.length, 0);
  await new Promise(resolve => gateway.server.close(resolve));
  available = true;
  gateway = await start();
  await gateway.flush();
  assert.equal(dispatched, 1);
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].id, 'durable-attempt');
  assert.equal(delivered[0].outcome, 'succeeded');
});
