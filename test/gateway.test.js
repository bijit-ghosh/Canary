import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createToolConnector } from '../src/tool-connectors.js';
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

  // Exercise the tool's own credential boundary and the async review flow with the real service.
  const direct = await fetch('http://127.0.0.1:' + tool.address().port + '/fixed', {
    method: 'POST', headers: { Authorization: 'Bearer ' + keys.caller }, body,
  });
  assert.equal(direct.status, 401);
  assert.equal(received.length, 1);
  await setup('controls', 'operator', { action: 'create-draft', requireApproval: true, reviewTier: 'high' });
  const gatewayUrl = 'http://127.0.0.1:' + gateway.server.address().port;
  const requested = await fetch(gatewayUrl + '/approval-requests', {
    method: 'POST', headers: { Authorization: 'Bearer ' + keys.caller, 'Content-Type': 'application/json',
      'Idempotency-Key': 'reviewed' },
    body: JSON.stringify({ actionJson: body, blastRadius: 'One synthetic draft', rollbackPlan: 'Delete the draft' }),
  });
  assert.equal(requested.status, 202, await requested.clone().text());
  assert.equal((await requested.json()).state, 'pending');
  assert.equal((await send('reviewed')).status, 409);
  assert.equal(received.length, 1);
  const queue = await fetch(canaryUrl + '/api/approval-requests', { headers: { Authorization: 'Bearer ' + keys.operator } });
  assert.equal((await queue.json()).requests[0].action_json, body);
  await setup('approval-requests/decide', 'operator', { id: 'reviewed', decision: 'approved', note: 'Checked scope' });
  const poll = await fetch(gatewayUrl + '/approval-requests/reviewed', { headers: { Authorization: 'Bearer ' + keys.caller } });
  const review = await poll.json();
  assert.equal(review.state, 'approved');
  assert.ok(!Object.hasOwn(review, 'action_json'));
  const dispatch = actionJson => fetch(gatewayUrl + '/execute', {
    method: 'POST', headers: { Authorization: 'Bearer ' + keys.caller, 'Content-Type': 'application/json',
      'Idempotency-Key': 'reviewed', 'Canary-Approval': review.approval_ref }, body: actionJson,
  });
  assert.equal((await dispatch('{}')).status, 409);
  assert.equal((await dispatch(body)).status, 200);
  assert.equal((await dispatch(body)).status, 409);
  assert.equal(received.length, 2);
  assert.equal(received[1].body, body);
  await gateway.flush();
  const auditAfter = await fetch(canaryUrl + '/api/evidence', { headers: { Authorization: 'Bearer ' + keys.verifier } });
  const entries = (await auditAfter.json()).entries.filter(entry => entry.kind.startsWith('approval.review'));
  assert.equal(entries.length, 2);
  assert.ok(entries.every(entry => !Object.hasOwn(JSON.parse(entry.data), 'action_json')));
  const mcp = (method, params, origin) => fetch(gatewayUrl + '/mcp', {
    method: 'POST', headers: { Authorization: 'Bearer ' + keys.caller, 'Content-Type': 'application/json',
      ...(origin ? { Origin: origin } : {}) },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const initialize = await mcp('initialize', { protocolVersion: '2025-03-26' });
  assert.equal((await initialize.json()).result.protocolVersion, '2025-03-26');
  const connector = createToolConnector({ gatewayUrl, key: keys.caller });
  assert.equal((await connector.openAITools())[0].function.name, 'canary_execute');
  assert.equal((await connector.anthropicTools())[0].input_schema.type, 'object');
  assert.equal((await connector.call('canary_approval_status', { id: 'reviewed' })).state, 'approved');
  const list = await mcp('tools/list');
  assert.equal((await list.json()).result.tools.length, 3);
  assert.equal((await mcp('tools/list', {}, 'https://example.com')).status, 403);
  const invoke = (name, args) => mcp('tools/call', { name, arguments: args }).then(response => response.json());
  const mcpAttempt = { id: 'mcp-reviewed', actionJson: body };
  assert.equal((await invoke('canary_execute', mcpAttempt)).result.isError, true);
  await invoke('canary_request_approval', { ...mcpAttempt, blastRadius: 'One synthetic draft', rollbackPlan: 'Delete it' });
  await setup('approval-requests/decide', 'operator', { id: mcpAttempt.id, decision: 'approved', note: 'Checked MCP attempt' });
  const mcpStatus = await invoke('canary_approval_status', { id: mcpAttempt.id });
  const mcpApproved = JSON.parse(mcpStatus.result.content[0].text);
  const confirmed = await invoke('canary_execute', { ...mcpAttempt, approvalRef: mcpApproved.approval_ref });
  assert.equal(JSON.parse(confirmed.result.content[0].text).status, 'forwarded');
  assert.equal((await invoke('canary_execute', { ...mcpAttempt, approvalRef: mcpApproved.approval_ref })).result.isError, true);
  assert.equal(received.length, 3);
  await gateway.flush();

  await new Promise(resolve => canary.close(resolve));
  assert.equal((await send('unavailable')).status, 503);
  assert.equal(received.length, 3);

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
