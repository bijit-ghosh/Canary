// Local latency smoke test: one process, in-memory SQLite, loopback HTTP. The numbers describe
// this machine only. They are not a capacity claim or a substitute for target-environment load tests.
import { once } from 'node:events';
import { createHash } from 'node:crypto';

Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
const { server } = await import('../src/server.js');
if (!server.listening) await once(server, 'listening');
const base = 'http://127.0.0.1:' + server.address().port + '/api/';
const sequential = Number(process.argv[2] ?? 300);
const concurrent = Number(process.argv[3] ?? 200);
const digest = value => createHash('sha256').update(value).digest('hex');
const call = async (route, role, body) => {
  const response = await fetch(base + route, { method: 'POST',
    headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  await response.arrayBuffer();
  return response.status;
};
const scope = { deployment: 'load', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
await call('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
await call('controls', 'operator', { action: 'act', requireApproval: false });
await call('validations', 'verifier', { deployment: 'load', version: 1, check: 'capability', verdict: 'pass', evidence: 'load' });
await call('assurance/profiles', 'operator', { deployment: 'load', semanticReview: 'advisory' });
const attempt = id => ({ ...scope, id, action: 'act', actionDigest: digest(id) });

const percentile = (values, p) => values[Math.min(values.length - 1, Math.ceil(p * values.length) - 1)];
const times = [];
let failures = 0;
for (let index = 0; index < sequential; index += 1) {
  const started = performance.now();
  if (await call('admissions', 'ingest', attempt('seq-' + index)) !== 201) failures += 1;
  times.push(performance.now() - started);
}
times.sort((a, b) => a - b);
const burstStarted = performance.now();
const statuses = await Promise.all(Array.from({ length: concurrent }, (_, index) => call('admissions', 'ingest', attempt('burst-' + index))));
const burstMs = performance.now() - burstStarted;
server.close();
const round = value => Math.round(value * 100) / 100;
console.log(JSON.stringify({
  scope: 'local single process, in-memory SQLite, loopback HTTP, advisory review on; not a capacity claim',
  node: process.version, at: new Date().toISOString(),
  sequential_admissions: { count: sequential, failures, p50_ms: round(percentile(times, 0.5)),
    p95_ms: round(percentile(times, 0.95)), max_ms: round(times.at(-1)) },
  concurrent_burst: { count: concurrent, ok: statuses.filter(status => status === 201).length, wall_ms: round(burstMs),
    per_second: round(concurrent / (burstMs / 1000)) },
}, null, 2));
