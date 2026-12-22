// Database outage drill for PostgreSQL storage. It runs admissions continuously against several
// Canary processes, runs a disruptive command against the database part-way through (a restart or
// failover), keeps going, then checks the guarantees that must survive an outage:
//   - no attempt was claimed twice, and every success left exactly one claim in the journal;
//   - every request either succeeded, was refused (409), or failed closed (5xx) with no claim;
//   - the exported journal's hash chain verifies;
//   - admissions recovered, and how long that took.
//
//   CANARY_DATABASE_URL=postgres://... node scripts/outage-drill.js \
//     --disrupt "pg_ctlcluster 16 main restart -m fast" [--processes 2] [--seconds 20] [--report drill.json]
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { verifyEvidence } from '../src/evidence.js';
import { startCluster } from './cluster.js';

const option = (argv, name, fallback) => {
  const index = argv.indexOf('--' + name);
  return index === -1 ? fallback : argv[index + 1];
};
const digest = id => createHash('sha256').update(id).digest('hex');

export async function runOutageDrill({ disrupt, processes = 2, seconds = 20, concurrency = 8 }) {
  if (!process.env.CANARY_DATABASE_URL) throw new Error('Set CANARY_DATABASE_URL: the drill exercises PostgreSQL storage.');
  if (!disrupt) throw new Error('Pass --disrupt with the command that restarts or fails over the database.');
  const cluster = await startCluster({ processes, databasePath: ':memory:' });
  try {
    const call = async (url, route, role, body) => {
      try {
        const response = await fetch(url + '/api/' + route, { method: body ? 'POST' : 'GET', signal: AbortSignal.timeout(40_000),
          headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
        return { status: response.status, data: await response.json().catch(() => null) };
      } catch (error) {
        return { status: 0, data: error.message };
      }
    };
    const scope = { deployment: 'drill', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
    await call(cluster.urls[0], 'policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
    await call(cluster.urls[0], 'controls', 'operator', { action: 'act', requireApproval: false });
    await call(cluster.urls[0], 'validations', 'verifier', { deployment: 'drill', version: 1, check: 'capability', verdict: 'pass', evidence: 'drill' });

    const started = Date.now();
    const deadline = started + seconds * 1000;
    const results = [];
    let disruptedAt = null;
    let disruptionDone = null;
    let counter = 0;
    // Each attempt is sent to two processes at once, so a recovering process races a healthy one.
    async function worker() {
      while (Date.now() < deadline) {
        const id = 'drill-' + (counter++);
        const body = { ...scope, id, action: 'act', actionDigest: digest(id) };
        const at = Date.now() - started;
        const pair = await Promise.all([0, 1].map(offset => call(cluster.urls[(counter + offset) % cluster.urls.length], 'admissions', 'ingest', body)));
        results.push({ id, at, ms: Date.now() - started - at, statuses: pair.map(result => result.status) });
      }
    }
    const disruption = (async () => {
      await new Promise(resolve => setTimeout(resolve, seconds * 1000 / 3));
      disruptedAt = Date.now() - started;
      // Asynchronous, so admissions keep arriving while the database is down.
      await promisify(exec)(disrupt);
      disruptionDone = Date.now() - started;
    })();
    await Promise.all([...Array.from({ length: concurrency }, worker), disruption]);

    // Wait for every process to be ready again, then check the guarantees.
    const readyBy = Date.now() + 60_000;
    for (const url of cluster.urls) {
      while ((await fetch(url + '/readyz').then(response => response.status).catch(() => 0)) !== 200) {
        if (Date.now() > readyBy) throw new Error('A Canary process did not become ready after the disruption.');
        await new Promise(resolve => setTimeout(resolve, 250));
      }
    }
    const evidence = await call(cluster.urls[0], 'evidence', 'operator');
    const checkpoint = await call(cluster.urls[1 % cluster.urls.length], 'evidence/checkpoint', 'operator');
    let chain;
    try { chain = { verified: verifyEvidence(evidence.data, checkpoint.data).trustedThrough === evidence.data.entries.length }; }
    catch (error) { chain = { verified: false, error: error.message }; }
    const claimed = new Map();
    for (const entry of evidence.data.entries.filter(item => item.kind === 'execution.claimed')) {
      const id = JSON.parse(entry.data).event_id;
      claimed.set(id, (claimed.get(id) ?? 0) + 1);
    }
    const doubleClaims = [...claimed.values()].filter(count => count > 1).length;
    const successes = results.filter(result => result.statuses.includes(201));
    const unexpected = results.filter(result => result.statuses.some(status => status !== 0 && status !== 201 && status !== 409 && status < 500));
    // A success the client saw must be in the journal; a claim with no reported success can happen
    // when the connection to the client failed after commit, and is reported, not hidden.
    const missing = successes.filter(result => !claimed.has(result.id)).length;
    const unreported = [...claimed.keys()].filter(id => !results.find(result => result.id === id)?.statuses.includes(201)).length;
    const failed = results.filter(result => !result.statuses.includes(201));
    const firstFailure = failed.length ? Math.min(...failed.map(result => result.at)) : null;
    const lastFailure = failed.length ? Math.max(...failed.map(result => result.at)) : null;
    const twoSuccesses = results.filter(result => result.statuses.filter(status => status === 201).length > 1).length;
    return {
      format: 'canary-outage-drill.v1',
      at: new Date().toISOString(), node: process.version, processes, seconds, concurrency,
      disruption: { startedMs: disruptedAt, finishedMs: disruptionDone },
      attempts: results.length, succeeded: successes.length, notSucceeded: failed.length,
      statusCounts: Object.fromEntries([...results.flatMap(result => result.statuses).reduce((map, status) =>
        map.set(status, (map.get(status) ?? 0) + 1), new Map())].sort((a, b) => a[0] - b[0])),
      failureWindowMs: firstFailure === null ? null : { from: firstFailure, to: lastFailure },
      guarantees: {
        noAttemptClaimedTwice: doubleClaims === 0 && twoSuccesses === 0,
        everyReportedSuccessJournaled: missing === 0,
        noUnexpectedStatuses: unexpected.length === 0,
        journalChainVerifies: chain.verified,
      },
      claimsWithoutReportedSuccess: unreported,
      slowestAdmissionMs: Math.max(...results.map(result => result.ms)),
      ...(process.env.CANARY_DRILL_DEBUG === '1' ? { timeline: results.filter(result => result.at > disruptedAt - 300 && result.at < disruptionDone + 300),
        logs: cluster.logs() } : {}),
      chain,
    };
  } finally {
    await cluster.stop();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const report = await runOutageDrill({
    disrupt: option(argv, 'disrupt', null),
    processes: Number(option(argv, 'processes', 2)),
    seconds: Number(option(argv, 'seconds', 20)),
    concurrency: Number(option(argv, 'concurrency', 8)),
  });
  const text = JSON.stringify(report, null, 2);
  const path = option(argv, 'report', null);
  if (path) await writeFile(path, text + '\n');
  console.log(text);
  if (Object.values(report.guarantees).some(held => !held)) process.exit(1);
}
