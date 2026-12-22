// Admission latency and throughput benchmark against a file-backed SQLite database in WAL mode or,
// with CANARY_DATABASE_URL set, a PostgreSQL schema. It starts one or more Canary processes, measures
// sequential latency and concurrent throughput, and prints a JSON report. The numbers describe the
// machine that ran it: rerun on the target hardware before relying on them.
//
//   node scripts/benchmark.js [--processes 1,4] [--requests 2000] [--concurrency 32] [--report file.json]
import { createHash } from 'node:crypto';
import { Agent, request as httpRequest } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { availableParallelism, cpus, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startCluster } from './cluster.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const round = value => Math.round(value * 100) / 100;
const percentile = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1))];
const summarize = times => {
  const sorted = [...times].sort((a, b) => a - b);
  return { p50_ms: round(percentile(sorted, 0.5)), p95_ms: round(percentile(sorted, 0.95)),
    p99_ms: round(percentile(sorted, 0.99)), max_ms: round(sorted.at(-1)) };
};

function option(argv, name, fallback) {
  const index = argv.indexOf('--' + name);
  return index === -1 ? fallback : argv[index + 1];
}

export async function runBenchmark({ processes = [1, 4], requests = 2000, concurrency = 32, sequential = 300 } = {}) {
  const agent = new Agent({ keepAlive: true, maxSockets: concurrency });
  const post = (base, route, role, body) => new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const started = performance.now();
    const call = httpRequest(base + '/api/' + route, { method: 'POST', agent, headers: {
      Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } },
    response => { response.resume(); response.on('end', () => resolve({ status: response.statusCode, ms: performance.now() - started })); });
    call.on('error', reject);
    call.end(payload);
  });
  const scope = { deployment: 'bench', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  const attempt = id => ({ ...scope, id, action: 'act', actionDigest: digest(id) });
  const runs = [];
  for (const count of processes) {
    const directory = await mkdtemp(join(tmpdir(), 'canary-bench-'));
    const cluster = await startCluster({ processes: count, databasePath: join(directory, 'canary.sqlite') });
    try {
      const [first] = cluster.urls;
      await post(first, 'policies', 'operator', { ...scope, maxAgeMinutes: 600, paused: false });
      await post(first, 'controls', 'operator', { action: 'act', requireApproval: false });
      await post(first, 'validations', 'verifier', { deployment: 'bench', version: 1, check: 'capability', verdict: 'pass', evidence: 'bench' });
      for (let index = 0; index < 50; index++) await post(cluster.urls[index % count], 'admissions', 'ingest', attempt('warm-' + index));

      // Sequential: one request at a time, so latency excludes queueing.
      const seqAdmission = [];
      const seqTwoStep = [];
      let failures = 0;
      for (let index = 0; index < sequential; index++) {
        const result = await post(cluster.urls[index % count], 'admissions', 'ingest', attempt('seq-' + count + '-' + index));
        if (result.status !== 201) failures += 1;
        seqAdmission.push(result.ms);
        const id = 'two-' + count + '-' + index;
        const gate = await post(cluster.urls[index % count], 'gates', 'ingest', attempt(id));
        const claim = await post(cluster.urls[index % count], 'claims', 'ingest', { id, actionDigest: digest(id) });
        if (gate.status !== 200 && gate.status !== 201 || claim.status !== 201) failures += 1;
        seqTwoStep.push(gate.ms + claim.ms);
      }

      // Concurrent: `concurrency` clients spread over the processes issue `requests` admissions.
      const times = [];
      let next = 0;
      let ok = 0;
      const started = performance.now();
      await Promise.all(Array.from({ length: concurrency }, async (_, worker) => {
        while (next < requests) {
          const index = next++;
          const result = await post(cluster.urls[worker % count], 'admissions', 'ingest', attempt('burst-' + count + '-' + index));
          if (result.status === 201) ok += 1;
          times.push(result.ms);
        }
      }));
      const wallMs = performance.now() - started;
      runs.push({ processes: count,
        sequential_admission: { count: sequential, ...summarize(seqAdmission) },
        sequential_gate_then_claim: { count: sequential, ...summarize(seqTwoStep) },
        concurrent_admission: { count: requests, concurrency, ok, ...summarize(times), per_second: round(requests / (wallMs / 1000)) },
        failures });
    } finally {
      await cluster.stop();
      await rm(directory, { recursive: true, force: true });
    }
  }
  agent.destroy();
  const postgres = Boolean(process.env.CANARY_DATABASE_URL);
  return {
    format: 'canary-benchmark.v1',
    storage: postgres ? 'postgres' : 'sqlite',
    scope: (postgres ? 'Canary processes and PostgreSQL on one host over loopback'
      : 'One host, file-backed SQLite in WAL mode, loopback HTTP') + ', demo credentials. Measures this machine only; not a capacity guarantee.',
    node: process.version, cpu: cpus()[0]?.model ?? 'unknown', cpus: availableParallelism(), at: new Date().toISOString(),
    runs,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const report = await runBenchmark({
    processes: option(argv, 'processes', '1,4').split(',').map(Number),
    requests: Number(option(argv, 'requests', 2000)),
    concurrency: Number(option(argv, 'concurrency', 32)),
    sequential: Number(option(argv, 'sequential', 300)),
  });
  const text = JSON.stringify(report, null, 2);
  const path = option(argv, 'report', null);
  if (path) await writeFile(path, text + '\n');
  console.log(text);
  if (report.runs.some(run => run.failures || run.concurrent_admission.ok !== run.concurrent_admission.count)) process.exit(1);
}
