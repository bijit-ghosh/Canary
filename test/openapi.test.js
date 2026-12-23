import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { startCanary } from '../packages/sdk/test/canary-server.js';
import { buildSpec, check, serverRoutes } from '../scripts/openapi.js';

test('the API description covers every server route and is current', () => {
  assert.deepEqual(check(), []);
  execFileSync(process.execPath, ['scripts/openapi.js', '--check'], { stdio: 'pipe' });
  // The check notices a route the description leaves out.
  const spec = buildSpec();
  delete spec.paths['/api/receipts/redeem'];
  assert.ok(check(spec).includes('Undescribed server route: POST /api/receipts/redeem'));
  assert.ok(serverRoutes().routes.has('POST /api/gates'));
});

test('a running server serves the description, and enforces exactly the roles it documents', async t => {
  const canary = await startCanary(t, { CANARY_AUDITOR_KEY: 'auditor-key-for-contract-test-0001' });
  const served = await (await fetch(canary.baseUrl + '/openapi.json')).json();
  assert.deepEqual(served, JSON.parse(JSON.stringify(buildSpec())));

  const keys = { operator: 'demo-operator', verifier: 'demo-verifier', ingest: 'demo-ingest', researcher: 'demo-researcher',
    advisor: 'demo-advisor', auditor: 'auditor-key-for-contract-test-0001' };
  const mismatches = [];
  for (const [path, operations] of Object.entries(served.paths)) {
    if (!path.startsWith('/api/')) continue;
    for (const [method, operation] of Object.entries(operations)) {
      const allowed = operation['x-canary-roles'];
      if (!allowed) continue;
      const url = canary.baseUrl + path.replace('{id}', path.startsWith('/api/incidents/') ? '1' : 'missing');
      for (const [role, key] of Object.entries(keys)) {
        const response = await fetch(url, { method: method.toUpperCase(), body: method === 'post' ? '{}' : undefined,
          headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' } });
        await response.arrayBuffer();
        const refused = response.status === 401 || response.status === 403;
        if (refused === allowed.includes(role)) mismatches.push(`${method.toUpperCase()} ${path} as ${role}: ${response.status}`);
      }
    }
  }
  assert.deepEqual(mismatches, []);
});
