import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { accessGuard, databaseCounterStore, memoryCounterStore } from '../src/access-guard.js';
import { startCluster } from '../scripts/cluster.js';
import { startCanary } from '../packages/sdk/test/canary-server.js';

const call = (canary, path, key, source, init = {}) => fetch(canary.baseUrl + path, { ...init,
  headers: { Authorization: 'Bearer ' + key, 'X-Forwarded-For': source, 'Content-Type': 'application/json', ...init.headers } });

test('a source that keeps failing authentication is throttled, and refusals become signals and metrics', async t => {
  const canary = await startCanary(t, { CANARY_TRUST_PROXY: '1', CANARY_AUTH_FAILURE_LIMIT: '5',
    CANARY_DENIAL_ALERT_THRESHOLD: '3', CANARY_METRICS_KEY: 'test-metrics-scrape-key-0001', CANARY_RECEIPT_KEY_MAX_AGE_DAYS: '0.0000001' });
  const attacker = '203.0.113.7';
  for (let i = 0; i < 5; i++) assert.equal((await call(canary, '/api/monitoring', 'guess-' + i, attacker)).status, 401);
  // The limit is reached: even a valid key from this source is refused until the failures age out.
  const throttled = await call(canary, '/api/monitoring', 'demo-operator', attacker);
  assert.equal(throttled.status, 429);
  assert.ok(Number(throttled.headers.get('retry-after')) > 0);
  assert.match(await throttled.text(), /Too many failed sign-ins/);
  // Other sources are unaffected.
  assert.equal((await call(canary, '/api/monitoring', 'demo-operator', '198.51.100.2')).status, 200);

  // A valid credential probing routes it is not scoped for.
  for (let i = 0; i < 3; i++) assert.equal((await call(canary, '/api/monitoring', 'demo-ingest', '198.51.100.3')).status, 403);

  const monitoring = await (await call(canary, '/api/monitoring', 'demo-operator', '198.51.100.2')).json();
  const signal = kind => monitoring.signals.find(item => item.kind === kind);
  assert.equal(signal('auth_failures').subject, attacker);
  assert.equal(signal('auth_failures').severity, 'high');
  assert.equal(signal('auth_failures').deployment, 'workspace');
  assert.equal(signal('access_denials').subject, 'ingest');
  assert.match(signal('access_denials').detail, /^About 3 requests refused/);
  assert.equal(signal('receipt_key_age').severity, 'medium');
  assert.match(signal('receipt_key_age').detail, /Rotate it/);
  const dashboard = await (await call(canary, '/api/dashboard', 'demo-operator', '198.51.100.2')).json();
  assert.ok(dashboard.monitoring.signals.some(item => item.kind === 'auth_failures'));

  const metrics = await (await call(canary, '/metrics', 'test-metrics-scrape-key-0001', '198.51.100.2')).text();
  assert.match(metrics, /canary_access_refusals_total\{reason="auth_failure"\} 5/);
  assert.match(metrics, /canary_access_refusals_total\{reason="auth_throttled"\} 1/);
  assert.match(metrics, /canary_access_refusals_total\{reason="forbidden"\} 3/);
});

test('a credential over its request rate gets 429 with Retry-After, and others keep working', async t => {
  const canary = await startCanary(t, { CANARY_RATE_LIMIT_PER_MINUTE: '3' });
  const statuses = [];
  for (let i = 0; i < 4; i++) statuses.push((await call(canary, '/api/monitoring', 'demo-operator', 'x')).status);
  assert.deepEqual(statuses, [200, 200, 200, 429]);
  const limited = await call(canary, '/api/monitoring', 'demo-operator', 'x');
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get('retry-after')) >= 1);
  // The proxy header is ignored without CANARY_TRUST_PROXY, and the verifier has its own budget.
  const monitoring = await (await call(canary, '/api/monitoring', 'demo-verifier', 'y')).json();
  const limitedSignal = monitoring.signals.find(item => item.kind === 'rate_limited');
  assert.equal(limitedSignal.subject, 'operator');
  assert.match(limitedSignal.detail, /^About 2 requests refused for exceeding 3 per minute/);
});

test('counts decay over the window, memory stays bounded, and configuration is validated', () => {
  let now = 0;
  const guard = accessGuard({ env: { CANARY_AUTH_FAILURE_LIMIT: '2', CANARY_ACCESS_WINDOW_SECONDS: '60' }, clock: () => now });
  guard.authFailed('a');
  now = 30_000;
  guard.authFailed('a');
  assert.equal(guard.throttled('a'), 30);
  // In the next bucket the earlier failures still count in proportion to their overlap with the window...
  now = 75_000;
  assert.equal(guard.throttled('a'), 0);
  guard.authFailed('a');
  now = 80_000;
  assert.equal(guard.throttled('a'), 40);
  // ...and are gone two windows later.
  now = 200_000;
  assert.equal(guard.throttled('a'), 0);
  assert.equal(guard.signals().length, 0);
  const store = memoryCounterStore({ maxEntries: 100 });
  const sprayed = accessGuard({ env: {}, store });
  for (let i = 0; i < 1_000; i++) sprayed.authFailed('spray-' + i);
  assert.ok(store.recent(['auth'], 0, 10_000).length <= 100);
  assert.equal(guard.source({ headers: { 'x-forwarded-for': '1.2.3.4' }, socket: { remoteAddress: '10.0.0.1' } }), '10.0.0.1');
  const behindProxy = accessGuard({ env: { CANARY_TRUST_PROXY: '1' } });
  assert.equal(behindProxy.source({ headers: { 'x-forwarded-for': 'spoofed, 1.2.3.4' }, socket: {} }), '1.2.3.4');
  assert.throws(() => accessGuard({ env: { CANARY_RATE_LIMIT_PER_MINUTE: 'lots' } }), /non-negative number/);
  assert.throws(() => accessGuard({ env: { CANARY_ACCESS_WINDOW_SECONDS: '0' } }), /must be positive/);
  // Rate limiting is off by default; throttling of failed sign-ins is on.
  assert.deepEqual(accessGuard({ env: {} }).config(), { windowSeconds: 600, authFailureLimit: 20, ratePerMinute: 0,
    denialThreshold: 10, trustProxy: false, store: 'memory' });
});

test('the database store counts atomically and prunes old rows', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(':memory:');
  const store = databaseCounterStore({ db, sql: text => db.prepare(text) });
  let now = 600_000;
  const guard = accessGuard({ env: { CANARY_AUTH_FAILURE_LIMIT: '3', CANARY_RATE_LIMIT_PER_MINUTE: '2' }, store, clock: () => now });
  assert.equal(guard.config().store, 'database');
  for (let i = 0; i < 3; i++) guard.authFailed('203.0.113.9');
  assert.ok(guard.throttled('203.0.113.9') > 0);
  assert.deepEqual([guard.take('ingest'), guard.take('ingest'), guard.take('ingest') > 0], [0, 0, true]);
  assert.deepEqual(guard.signals().map(signal => signal.kind).sort(), ['auth_failures', 'rate_limited']);
  now += 3 * 600_000;
  guard.authFailed('203.0.113.10');
  assert.deepEqual(db.prepare('SELECT DISTINCT subject FROM access_counters').all().map(row => row.subject), ['203.0.113.10']);
});

test('servers sharing one database enforce one limit together', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-guard-'));
  const cluster = await startCluster({ processes: 2, databasePath: join(directory, 'canary.sqlite'),
    env: { CANARY_TRUST_PROXY: '1', CANARY_AUTH_FAILURE_LIMIT: '4', CANARY_RATE_LIMIT_PER_MINUTE: '4' } });
  t.after(async () => { await cluster.stop(); await rm(directory, { recursive: true, force: true }); });
  const [a, b] = cluster.urls.map(baseUrl => ({ baseUrl }));
  // Failed sign-ins split across both servers still add up to the limit.
  for (const server of [a, b, a, b]) assert.equal((await call(server, '/api/monitoring', 'guess', '203.0.113.20')).status, 401);
  assert.equal((await call(a, '/api/monitoring', 'demo-verifier', '203.0.113.20')).status, 429);
  assert.equal((await call(b, '/api/monitoring', 'demo-verifier', '203.0.113.20')).status, 429);
  // One credential's rate is shared too: four requests across both servers, then the fifth is refused.
  const statuses = [];
  for (const server of [a, b, a, b, a]) statuses.push((await call(server, '/api/monitoring', 'demo-operator', 'x')).status);
  assert.deepEqual(statuses, [200, 200, 200, 200, 429], cluster.logs());
  // Either server reports what both saw.
  const monitoring = await (await call(b, '/api/monitoring', 'demo-verifier', 'y')).json();
  assert.ok(monitoring.signals.some(signal => signal.kind === 'auth_failures' && signal.subject === '203.0.113.20'));
  assert.ok(monitoring.signals.some(signal => signal.kind === 'rate_limited' && signal.subject === 'operator'));
});

test('every response carries a request ID, and the access log holds no secrets or payloads', async t => {
  const canary = await startCanary(t, { CANARY_ACCESS_LOG: '1' });
  const fresh = await call(canary, '/api/monitoring', 'demo-operator', 'x');
  assert.match(fresh.headers.get('x-request-id'), /^[0-9a-f-]{36}$/);
  const echoed = await call(canary, '/api/monitoring?secret=query-value', 'demo-operator', 'x', { headers: { 'X-Request-Id': 'ticket-42.a' } });
  assert.equal(echoed.headers.get('x-request-id'), 'ticket-42.a');
  // Unsafe IDs are replaced, so callers cannot inject into logs.
  const unsafe = await call(canary, '/api/monitoring', 'demo-operator', 'x', { headers: { 'X-Request-Id': 'bad id\\n{"forged":1}' } });
  assert.notEqual(unsafe.headers.get('x-request-id'), 'bad id\\n{"forged":1}');
  assert.equal((await call(canary, '/api/gates', 'wrong-key', 'x', { method: 'POST', body: '{"note":"payload-text"}' })).status, 401);
  await new Promise(resolve => setTimeout(resolve, 100));
  const lines = canary.output().split('\n').filter(line => line.startsWith('{')).map(line => JSON.parse(line));
  const entry = lines.find(line => line.request_id === 'ticket-42.a');
  assert.deepEqual(Object.keys(entry), ['time', 'request_id', 'method', 'route', 'status', 'duration_ms', 'credential', 'source']);
  assert.equal(entry.status, 200);
  assert.equal(entry.credential, 'operator');
  assert.ok(lines.some(line => line.status === 401 && line.credential === null));
  const raw = canary.output();
  for (const secret of ['query-value', 'payload-text', 'wrong-key', 'demo-operator']) assert.ok(!raw.includes(secret), secret);
});

test('wrong SCIM tokens count toward the same source throttle as wrong keys', async t => {
  const scimToken = 'scim-token-for-the-access-guard-test-0001';
  const canary = await startCanary(t, { CANARY_TRUST_PROXY: '1', CANARY_AUTH_FAILURE_LIMIT: '3', CANARY_SCIM_TOKEN: scimToken });
  const scim = (token, source) => call(canary, '/scim/v2/Users', token, source);
  for (let i = 0; i < 2; i++) assert.equal((await scim('wrong-scim-token-' + i, '203.0.113.30')).status, 401);
  assert.equal((await call(canary, '/api/monitoring', 'wrong-key', '203.0.113.30')).status, 401);
  // Three failures of either kind: the right token from that source is now refused too.
  assert.equal((await scim(scimToken, '203.0.113.30')).status, 429);
  assert.equal((await scim(scimToken, '203.0.113.31')).status, 200);
});
