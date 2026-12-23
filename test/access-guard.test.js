import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accessGuard } from '../src/access-guard.js';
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
  assert.match(signal('access_denials').detail, /^3 requests refused/);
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
  assert.match(limitedSignal.detail, /^2 requests refused for exceeding 3 per minute/);
});

test('failures age out of the window, memory stays bounded, and configuration is validated', () => {
  let now = 0;
  const guard = accessGuard({ env: { CANARY_AUTH_FAILURE_LIMIT: '2', CANARY_ACCESS_WINDOW_SECONDS: '60' }, clock: () => now });
  guard.authFailed('a');
  now = 30_000;
  guard.authFailed('a');
  assert.equal(guard.throttled('a'), 30);
  now = 60_001;
  assert.equal(guard.throttled('a'), 0);
  assert.equal(guard.signals().length, 0);
  for (let i = 0; i < 10_050; i++) guard.authFailed('spray-' + i);
  assert.ok(guard.signals().length === 0);
  assert.equal(guard.source({ headers: { 'x-forwarded-for': '1.2.3.4' }, socket: { remoteAddress: '10.0.0.1' } }), '10.0.0.1');
  const behindProxy = accessGuard({ env: { CANARY_TRUST_PROXY: '1' } });
  assert.equal(behindProxy.source({ headers: { 'x-forwarded-for': 'spoofed, 1.2.3.4' }, socket: {} }), '1.2.3.4');
  assert.throws(() => accessGuard({ env: { CANARY_RATE_LIMIT_PER_MINUTE: 'lots' } }), /non-negative number/);
  assert.throws(() => accessGuard({ env: { CANARY_ACCESS_WINDOW_SECONDS: '0' } }), /must be positive/);
  // Rate limiting is off by default; throttling of failed sign-ins is on.
  assert.deepEqual(accessGuard({ env: {} }).config(),
    { windowSeconds: 600, authFailureLimit: 20, ratePerMinute: 0, denialThreshold: 10, trustProxy: false });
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
