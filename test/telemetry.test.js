import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { createCanaryClient } from '../packages/sdk/src/client.js';
import { routeLabel } from '../src/telemetry.js';
import { registerDeployment, startCanary } from '../packages/sdk/test/canary-server.js';

test('route labels stay bounded', () => {
  assert.equal(routeLabel('GET', '/api/gates/some-id/explanation'), 'GET /api/gates/{id}/explanation');
  assert.equal(routeLabel('GET', '/api/agent-runs/run%201'), 'GET /api/agent-runs/{id}');
  assert.equal(routeLabel('POST', '/api/admissions'), 'POST /api/admissions');
  assert.equal(routeLabel('GET', '/random/' + 'x'.repeat(80)), 'GET other');
});

test('Prometheus metrics and OTLP traces cover admission without action bytes or credentials', async t => {
  const exported = [];
  const collector = createServer(async (request, response) => {
    const parts = [];
    for await (const chunk of request) parts.push(chunk);
    exported.push({ path: request.url, headers: request.headers, body: JSON.parse(Buffer.concat(parts).toString()) });
    response.writeHead(200, { 'Content-Type': 'application/json' }).end('{}');
  }).listen(0, '127.0.0.1');
  await once(collector, 'listening');
  t.after(() => new Promise(resolve => collector.close(resolve)));
  const metricsKey = 'metrics-scrape-key-000000000000';
  const canary = await startCanary(t, { OTEL_EXPORTER_OTLP_ENDPOINT: 'http://127.0.0.1:' + collector.address().port,
    OTEL_EXPORTER_OTLP_HEADERS: 'x-collector-token=abc', OTEL_SERVICE_NAME: 'canary-test', CANARY_METRICS_KEY: metricsKey });
  const scope = await registerDeployment(canary, { 'send-note': false, refund: true });
  const parentTrace = '0af7651916cd43dd8448eb211c80319c';
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey,
    traceparent: () => '00-' + parentTrace + '-b7ad6b7169203331-01' });
  const secretBody = '{"note":"do-not-export-this"}';
  await client.admitAtomic({ ...scope, id: 'telemetry-1', action: 'send-note' }, secretBody);
  await assert.rejects(client.admitAtomic({ ...scope, id: 'telemetry-2', action: 'refund' }, '{}'), /approval/);
  const response = await fetch(canary.baseUrl + '/api/admissions', { method: 'POST',
    headers: { Authorization: 'Bearer demo-ingest', 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...scope, id: 'telemetry-3', action: 'send-note', actionDigest: 'b'.repeat(64) }) });
  assert.match(response.headers.get('traceparent'), /^00-[a-f0-9]{32}-[a-f0-9]{16}-01$/);

  // Scrape with the dedicated key, an operator key, and refuse an ingest key.
  const scrape = key => fetch(canary.baseUrl + '/metrics', { headers: key ? { Authorization: 'Bearer ' + key } : {} });
  assert.equal((await scrape()).status, 401);
  assert.equal((await scrape('demo-ingest')).status, 403);
  assert.equal((await scrape('demo-operator')).status, 200);
  const metrics = await (await scrape(metricsKey)).text();
  assert.match(metrics, /^# TYPE canary_admission_decisions_total counter$/m);
  assert.match(metrics, new RegExp('canary_admission_decisions_total\\{route="admission",deployment="' + scope.deployment + '",decision="allow"\\} 2'));
  assert.match(metrics, new RegExp('canary_admission_decisions_total\\{route="admission",deployment="' + scope.deployment + '",decision="deny"\\} 1'));
  assert.match(metrics, /canary_http_request_duration_seconds_bucket\{route="POST \/api\/admissions",le="\+Inf"\} 3/);
  assert.match(metrics, /^canary_journal_entries \d+$/m);
  assert.match(metrics, /^canary_trace_export_enabled 1$/m);
  assert.doesNotMatch(metrics, /do-not-export|demo-ingest|metrics-scrape-key/);

  // Spans are flushed every two seconds.
  for (let wait = 0; wait < 60 && !exported.length; wait++) await new Promise(resolve => setTimeout(resolve, 100));
  assert.ok(exported.length, 'no spans were exported');
  assert.equal(exported[0].path, '/v1/traces');
  assert.equal(exported[0].headers['x-collector-token'], 'abc');
  const resource = exported[0].body.resourceSpans[0];
  assert.deepEqual(resource.resource.attributes, [{ key: 'service.name', value: { stringValue: 'canary-test' } }]);
  const spans = exported.flatMap(batch => batch.body.resourceSpans[0].scopeSpans[0].spans);
  const attributes = span => Object.fromEntries(span.attributes.map(({ key, value }) => [key, Object.values(value)[0]]));
  const allowed = spans.find(span => attributes(span)['canary.event_id'] === 'telemetry-1');
  assert.equal(allowed.traceId, parentTrace);
  assert.equal(allowed.parentSpanId, 'b7ad6b7169203331');
  assert.equal(allowed.name, 'canary.admission');
  assert.deepEqual({ ...attributes(allowed) }, { 'canary.route': 'admission', 'canary.event_id': 'telemetry-1',
    'canary.deployment': scope.deployment, 'canary.action': 'send-note', 'canary.decision': 'allow',
    'http.response.status_code': '201' });
  const denied = spans.find(span => attributes(span)['canary.event_id'] === 'telemetry-2');
  assert.equal(attributes(denied)['canary.decision'], 'deny');
  assert.match(attributes(denied)['canary.reason'], /approval/);
  assert.doesNotMatch(JSON.stringify(exported), /do-not-export|demo-ingest|Bearer/);
});

test('telemetry stays off unless configured, and a short metrics key is refused', async t => {
  const canary = await startCanary(t);
  const metrics = await (await fetch(canary.baseUrl + '/metrics', { headers: { Authorization: 'Bearer demo-verifier' } })).text();
  assert.match(metrics, /^canary_trace_export_enabled 0$/m);
  await assert.rejects(startCanary(t, { CANARY_METRICS_KEY: 'short' }), /did not start/);
});

test('a last check withholds credentials and receipts from spans, request IDs and the access log', async t => {
  const { createLeakGuard, createTelemetry } = await import('../src/telemetry.js');
  const named = 'named-principal-key-not-in-env-0001';
  const guard = createLeakGuard({ env: { CANARY_SCIM_TOKEN: 'scim-token-value-0000000000',
    CANARY_DATABASE_URL: 'postgres://canary:db-password-123@db/canary', OTEL_EXPORTER_OTLP_HEADERS: 'x-token=collector-secret' },
    isKey: value => value === named });
  assert.equal(guard.clean('refund approved'), 'refund approved');
  assert.equal(guard.clean('a'.repeat(64)), 'a'.repeat(64));
  for (const leak of ['token scim-token-value-0000000000', 'db-password-123', 'collector-secret', 'Bearer abc',
    'x canary-receipt.v1.abc.def', '-----BEGIN PRIVATE KEY-----', 'key=' + named]) {
    assert.equal(guard.clean(leak), '[withheld]', leak);
  }
  assert.equal(guard.withheld(), 7);

  const sent = [];
  const telemetry = createTelemetry({ env: { CANARY_OTLP_TRACES_ENDPOINT: 'http://127.0.0.1:9/v1/traces' }, guard,
    sql: () => ({ get: () => ({ n: 0 }) }),
    fetchImpl: async (url, options) => { sent.push(JSON.parse(options.body)); return new Response('{}'); } });
  const span = telemetry.startSpan('canary.gate');
  telemetry.endSpan(span, { 'canary.deployment': 'refunds', 'canary.reason': 'leaked ' + named }, 'failed with Bearer xyz');
  await telemetry.flush();
  const exported = sent[0].resourceSpans[0].scopeSpans[0].spans[0];
  assert.deepEqual(exported.attributes.map(item => item.value.stringValue), ['refunds', '[withheld]']);
  assert.equal(exported.status.message, '[withheld]');
  assert.match(telemetry.render(), /canary_telemetry_withheld_total 9/);

  // A client that sends its own key as a request ID gets a fresh ID, and monitoring says so.
  const key = 'ingest-key-for-leak-test-00000001';
  const canary = await startCanary(t, { CANARY_INGEST_KEY: key, CANARY_ACCESS_LOG: '1' });
  const response = await fetch(canary.baseUrl + '/healthz', { headers: { 'X-Request-Id': key } });
  assert.match(response.headers.get('x-request-id'), /^[0-9a-f-]{36}$/);
  assert.ok(!canary.output().includes(key));
  const signal = (await canary.api('monitoring', 'operator')).signals.find(item => item.kind === 'telemetry_withheld');
  assert.match(signal.detail, /^Canary withheld 1 telemetry or log value/);
});
