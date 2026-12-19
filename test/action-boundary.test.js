import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { createToolGateway } from '../src/gateway.js';

const fingerprint = key => createHash('sha256').update(key).digest('hex');
const keys = {
  opsA: 'boundary-operator-a-key-000000', opsB: 'boundary-operator-b-key-000000',
  qa: 'boundary-verifier-key-000000000', flow: 'boundary-ingest-flow-key-000000',
  other: 'boundary-ingest-other-key-00000', gw: 'boundary-ingest-gateway-key-0000',
};
const operatorRoutes = ['POST /api/policies', 'POST /api/controls', 'POST /api/assurance/profiles',
  'POST /api/approval-requests/decide', 'POST /api/approvals', 'GET /api/assurance/coverage', 'GET /api/gates/*/explanation'];
const ingestRoutes = ['POST /api/gates', 'POST /api/claims', 'POST /api/admissions', 'POST /api/approval-requests', 'POST /api/events'];

test('identity-bound claims, gateway-only execution, two-person approval and fail-closed signing', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-boundary-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'principals.json');
  await writeFile(path, JSON.stringify({ version: 1, principals: [
    { id: 'ops-a', role: 'operator', keySha256: fingerprint(keys.opsA), allow: operatorRoutes },
    { id: 'ops-b', role: 'operator', keySha256: fingerprint(keys.opsB), allow: operatorRoutes },
    { id: 'qa', role: 'verifier', keySha256: fingerprint(keys.qa), allow: ['POST /api/validations', 'GET /api/assurance/coverage'] },
    { id: 'flow', role: 'ingest', keySha256: fingerprint(keys.flow), allow: ingestRoutes },
    { id: 'other', role: 'ingest', keySha256: fingerprint(keys.other), allow: ingestRoutes },
    { id: 'gw', role: 'ingest', gateway: true, keySha256: fingerprint(keys.gw), allow: ingestRoutes },
  ] }));
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_CREDENTIALS_FILE: path, CANARY_REQUIRE_NAMED_CREDENTIALS: '1', CANARY_OPERATOR_KEY: '',
    CANARY_INGEST_KEY: '', CANARY_VERIFIER_KEY: '', CANARY_AUDITOR_KEY: '', CANARY_ADVISOR_KEY: '' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  async function api(route, who, data, status = 200) {
    const response = await fetch(base + route, {
      method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + keys[who], 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data),
    });
    const result = await response.json();
    assert.equal(response.status, status, route + ': ' + JSON.stringify(result));
    return result;
  }
  async function deployment(name, profile) {
    const scope = { deployment: name, model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
    await api('policies', 'opsA', { ...scope, maxAgeMinutes: 60, paused: false });
    if (profile) await api('assurance/profiles', 'opsA', { deployment: name, ...profile });
    await api('validations', 'qa', { deployment: name, version: 1, check: 'capability', verdict: 'pass', evidence: 'fixture' });
    return (id, action = 'act', extra = {}) => ({ ...scope, id, action, actionDigest: digestAction(id), ...extra });
  }
  await api('controls', 'opsA', { action: 'act', requireApproval: false });

  // A gate requested by one named principal cannot be claimed with another credential.
  const bound = await deployment('bound');
  assert.equal((await api('gates', 'flow', bound('b-1'))).decision, 'allow');
  assert.equal((await api('claims', 'other', bound('b-1'), 409)).reason, 'Claim must come from the principal that requested the gate');
  assert.equal((await api('claims', 'flow', bound('b-1'), 201)).decision, 'allow');
  assert.equal((await api('claims', 'flow', bound('b-1'), 409)).reason, 'Execution authorization already claimed');
  assert.equal((await api('gates', 'flow', bound('b-2'))).decision, 'allow');
  assert.equal((await api('claims', 'flow', { ...bound('b-2'), actionDigest: digestAction('other bytes') }, 409)).reason,
    'Action digest does not match the gate');

  // Gateway-only execution path.
  const gateway = await deployment('gw-only', { executionPath: 'gateway' });
  assert.equal((await api('gates', 'flow', gateway('g-1'))).reason, 'Execution must come through a registered gateway credential');
  assert.equal((await api('admissions', 'gw', gateway('g-2'), 201)).decision, 'allow');
  const explanation = await api('gates/g-2/explanation', 'opsA');
  assert.equal(explanation.explanation.caller, 'ingest:gw');
  assert.equal(explanation.explanation.execution_path, 'gateway');
  const coverage = await api('assurance/coverage?deployment=gw-only', 'qa');
  assert.equal(coverage.boundaries.find(item => item.control === 'execution_path').state, 'enforced');
  assert.deepEqual(coverage.claims_last_30_days, { total: 1, via_gateway_principal: 1, named_principal: 1 });

  // Two distinct reviewers are required; a shared or repeated reviewer cannot satisfy the quorum.
  await api('controls', 'opsA', { action: 'transfer', requireApproval: true, reviewTier: 'high' });
  const quorum = await deployment('quorum', { approvalQuorum: 2 });
  const review = id => ({ id, deployment: 'quorum', action: 'transfer', actionJson: JSON.stringify({ id }),
    blastRadius: 'One record', rollbackPlan: 'Reverse it' });
  const transfer = (id, approvalRef) => ({ ...quorum(id, 'transfer'), actionDigest: digestAction(JSON.stringify({ id })), approvalRef });
  await api('approval-requests', 'flow', review('q-1'), 200);
  const first = await api('approval-requests/decide', 'opsA', { id: 'q-1', decision: 'approved', note: 'ok' });
  assert.deepEqual([first.state, first.approvals, first.quorum], ['pending', 1, 2]);
  await api('approval-requests/decide', 'opsA', { id: 'q-1', decision: 'approved', note: 'again' }, 409);
  const second = await api('approval-requests/decide', 'opsB', { id: 'q-1', decision: 'approved', note: 'ok too' });
  assert.deepEqual([second.state, second.approvals], ['approved', 2]);
  assert.equal((await api('admissions', 'flow', transfer('q-1', second.approval_ref), 201)).decision, 'allow');
  await api('approval-requests', 'flow', review('q-2'));
  await api('approval-requests/decide', 'opsA', { id: 'q-2', decision: 'approved', note: 'ok' });
  assert.equal((await api('approval-requests/decide', 'opsB', { id: 'q-2', decision: 'denied', note: 'no' })).state, 'denied');
  await api('controls', 'opsA', { action: 'plain', requireApproval: true });
  await api('approvals', 'opsA', { ...quorum('q-3', 'plain'), workflow: 'w', reference: 'single' });
  assert.equal((await api('gates', 'flow', quorum('q-3', 'plain', { approvalRef: 'single' }))).reason,
    '2-person approval through the review queue is required');

  // Requiring signed validation without configured keys fails closed.
  const signed = await deployment('signed', { signedValidation: 'required' });
  assert.equal((await api('gates', 'flow', signed('s-1'))).reason, 'Fresh passing validation required: capability');
  const signedCoverage = await api('assurance/coverage?deployment=signed', 'opsA');
  assert.match(signedCoverage.boundaries.find(item => item.control === 'signed_validation').detail, /fail closed/);
});

test('gateway payload rules reject malformed arguments before any admission', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-payload-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  let admissions = 0;
  const canary = createServer((request, response) => { admissions += 1; response.writeHead(503).end('{}'); }).listen(0, '127.0.0.1');
  await once(canary, 'listening');
  t.after(() => new Promise(resolve => canary.close(resolve)));
  const config = { canaryUrl: 'http://127.0.0.1:' + canary.address().port, targetUrl: 'http://127.0.0.1:9/', allowLoopbackHttp: true,
    scope: { deployment: 'p', workflow: 'w', model: 'm', infrastructure: 'i', harness: 'h', tier: 'sandbox' },
    agent: 'a', action: 'draft', outboxPath: join(directory, 'outbox.sqlite'),
    callerKey: 'caller-key-0000000000000000', targetKey: 'tool-key-000000000000000000', canaryKey: 'ingest-key-0000000000000000' };
  assert.throws(() => createToolGateway({ ...config, payloadRules: { unknown: true } }), /payloadRules/);
  const gateway = createToolGateway({ ...config, payloadRules: { requiredKeys: ['to'], allowedKeys: ['body'], maxStringLength: 20, maxDepth: 2 } });
  gateway.server.listen(0, '127.0.0.1');
  await once(gateway.server, 'listening');
  t.after(() => new Promise(resolve => gateway.server.close(resolve)));
  const send = async (id, body) => {
    const response = await fetch('http://127.0.0.1:' + gateway.server.address().port + '/execute', { method: 'POST',
      headers: { Authorization: 'Bearer ' + config.callerKey, 'Content-Type': 'application/json', 'Idempotency-Key': id },
      body: JSON.stringify(body) });
    return [response.status, (await response.json()).error];
  };
  assert.deepEqual(await send('a', { body: 'x' }), [422, 'Tool arguments violate the gateway payload rules: missing required argument.']);
  assert.equal((await send('b', { to: 'x', cc: 'y' }))[0], 422);
  assert.equal((await send('c', { to: 'x'.repeat(21) }))[0], 422);
  assert.equal((await send('d', { to: 'x', body: { nested: { deeper: 'x' } } }))[0], 422);
  assert.equal(admissions, 0, 'rejected arguments never reach Canary');
  // The MCP tool path enforces the same rules before admission.
  const viaMcp = await (await fetch('http://127.0.0.1:' + gateway.server.address().port + '/mcp', { method: 'POST',
    headers: { Authorization: 'Bearer ' + config.callerKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'canary_execute', arguments: { id: 'mcp-a', actionJson: JSON.stringify({ to: 'x', cc: 'y' }) } } }) })).json();
  assert.equal(viaMcp.result.isError, true);
  assert.equal(viaMcp.result.content[0].text, 'Tool arguments violate the gateway payload rules.');
  assert.equal(admissions, 0, 'rejected MCP arguments never reach Canary');
  assert.equal((await send('e', { to: 'x', body: 'hello' }))[0], 503, 'valid arguments proceed to admission');
  assert.equal(admissions, 1);
});
