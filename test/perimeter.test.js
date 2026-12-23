import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { startCanary } from '../packages/sdk/test/canary-server.js';
import { probeBoundary } from '../scripts/boundary-probe.js';
import { digestAction } from '../src/client.js';

async function tool(t, handler) {
  const server = createServer(handler).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return 'http://127.0.0.1:' + server.address().port + '/act';
}

test('the perimeter lists enterprise systems and proves which ones refuse calls that bypass Canary', async t => {
  const canary = await startCanary(t);
  async function call(route, role, body, status = 200) {
    const response = await fetch(canary.baseUrl + '/api/' + route, { method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    const data = await response.json();
    assert.equal(response.status, status, route + ': ' + JSON.stringify(data));
    return data;
  }
  // Two real tools: one refuses anything without a receipt it can verify, one accepts every call.
  const guarded = await tool(t, (request, response) => {
    response.writeHead(request.headers['canary-receipt'] ? 403 : 401).end();
  });
  const leaky = await tool(t, (request, response) => response.writeHead(200).end('{}'));

  const system = (name, extra = {}) => ({ system: name, kind: 'tool', owner: 'payments-team', enforcement: 'receipt',
    actions: ['pay'], expectedVersion: 0, ...extra });
  await call('perimeter/systems', 'verifier', system('ledger'), 403);
  await call('perimeter/systems', 'operator', system('ledger', { enforcement: 'maybe' }), 400);
  await call('perimeter/systems', 'operator', system('ledger', { endpoint: 'https://user:pw@example.test/x' }), 400);
  await call('perimeter/systems', 'operator', system('ledger', { actions: [] }), 400);
  const ledger = await call('perimeter/systems', 'operator', system('ledger', { endpoint: guarded, actions: ['pay', 'refund', 'pay'] }), 201);
  assert.deepEqual(ledger.actions, ['pay', 'refund']);
  await call('perimeter/systems', 'operator', system('ledger', { endpoint: guarded }), 409);
  await call('perimeter/systems', 'operator', system('crm', { kind: 'saas', endpoint: leaky, actions: ['update_contact'], enforcement: 'gateway' }), 201);
  await call('perimeter/systems', 'operator', system('wiki', { kind: 'saas', actions: ['edit_page'], enforcement: 'none' }), 201);
  await call('controls', 'operator', { action: 'delete_repo', requireApproval: true });
  // An agent action admitted for a system nobody registered: it crossed the perimeter at an unknown point.
  const scope = { deployment: 'perimeter-lab', model: 'm@1', infrastructure: 'lab', harness: 'h', workflow: 'w', tier: 'sandbox' };
  await call('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await call('controls', 'operator', { action: 'export_customers', requireApproval: false });
  await call('validations', 'verifier', { deployment: 'perimeter-lab', version: 1, check: 'capability', verdict: 'pass', evidence: 'lab' });
  await call('gates', 'ingest', { ...scope, id: 'p-1', action: 'export_customers', actionDigest: digestAction('p-1') });

  let view = await call('perimeter', 'verifier');
  assert.deepEqual(view.systems.map(item => [item.system, item.status]),
    [['crm', 'unverified'], ['ledger', 'unverified'], ['wiki', 'outside']]);
  assert.ok(view.gaps.unmapped_controlled_actions.includes('delete_repo'));
  assert.deepEqual(view.gaps.unmapped_observed_actions.find(item => item.action === 'export_customers')?.gates, 1);
  assert.ok(!view.gaps.unmapped_controlled_actions.includes('pay'));

  // A verifier submits real probe reports, unchanged. Edited or mismatched reports are refused.
  const good = await probeBoundary({ toolUrl: guarded, toolKey: 'a-credential-the-agent-holds' });
  const bad = await probeBoundary({ toolUrl: leaky });
  assert.equal(good.passed, true);
  assert.equal(bad.passed, false);
  await call('perimeter/probes', 'operator', { system: 'ledger', report: good }, 403);
  await call('perimeter/probes', 'verifier', { system: 'ledger', report: { ...good, passed: false } }, 400);
  await call('perimeter/probes', 'verifier', { system: 'ledger', report: bad }, 409);
  await call('perimeter/probes', 'verifier', { system: 'wiki', report: good }, 409);
  await call('perimeter/probes', 'verifier', { system: 'nobody', report: good }, 404);
  await call('perimeter/probes', 'verifier', { system: 'ledger', report: good }, 201);
  await call('perimeter/probes', 'verifier', { system: 'ledger', report: good }, 201);
  const recorded = await call('perimeter/probes', 'verifier', { system: 'crm', report: bad }, 201);
  assert.ok(recorded.accepted.includes('no receipt'));

  view = await call('perimeter', 'operator');
  const byName = Object.fromEntries(view.systems.map(item => [item.system, item]));
  assert.equal(byName.ledger.status, 'enforced');
  assert.equal(byName.ledger.evidence.with_tool_credential, true);
  assert.equal(byName.crm.status, 'open');
  assert.match(byName.crm.reason, /no receipt/);
  assert.deepEqual(view.summary, { systems: 3, enforced: 1, unverified: 0, open: 1, outside: 1,
    enforced_share: 0.333, probe_max_age_hours: 168 });
  assert.deepEqual(view.gaps.exposed_actions.map(item => [item.action, item.status]),
    [['edit_page', 'outside'], ['update_contact', 'open']]);
  await call('perimeter', 'ingest', undefined, 403);

  // The perimeter feeds monitoring, so an open system or an unmapped action raises an alert.
  const monitoring = await call('monitoring', 'operator');
  const perimeterSignals = monitoring.signals.filter(item => item.kind.startsWith('perimeter_'))
    .map(item => [item.kind, item.subject, item.severity]);
  assert.deepEqual(perimeterSignals.filter(item => item[0] !== 'perimeter_unmapped_action'),
    [['perimeter_open', 'crm', 'critical'], ['perimeter_outside', 'wiki', 'medium']]);
  assert.ok(perimeterSignals.some(item => item[0] === 'perimeter_unmapped_action' && item[1] === 'export_customers' && item[2] === 'high'));
  assert.equal(monitoring.signals[0].kind, 'perimeter_open');
  const dashboard = await call('dashboard', 'operator');
  assert.equal(dashboard.perimeter.summary.open, 1);

  // A new version of a system needs new evidence: the old probe no longer counts.
  await call('perimeter/systems', 'operator', system('ledger', { endpoint: guarded, expectedVersion: 1 }), 201);
  view = await call('perimeter', 'verifier');
  assert.equal(view.systems.find(item => item.system === 'ledger').status, 'unverified');

  // Every change is journaled.
  const journal = await call('evidence', 'operator');
  const kinds = (journal.entries ?? journal).map(entry => entry.kind);
  assert.ok(kinds.includes('perimeter.system.registered'));
  assert.ok(kinds.includes('perimeter.probe.recorded'));
});
