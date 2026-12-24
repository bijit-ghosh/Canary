// The dashboard queries count differences between indexes instead of reading every row. These tests check them
// against a plain count over random records, and check that SQLite answers from indexes, not whole rows.
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { assuranceMetrics, reportingIndexes } from '../src/metrics.js';
import { monitoringSnapshot } from '../src/monitoring.js';
import { enterprisePerimeter } from '../src/perimeter.js';
import { openDatabase } from '../src/storage/index.js';
import { onPostgres } from './storage.js';

const now = '2026-12-20T00:00:00.000Z';
const ago = minutes => new Date(Date.parse(now) - minutes * 60_000).toISOString();

function openReporting(t) {
  const db = openDatabase({ env: { ...process.env, CANARY_DB: ':memory:' }, demo: true, DatabaseSync });
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE scaling_policies (deployment TEXT PRIMARY KEY);
    CREATE TABLE controls (action TEXT PRIMARY KEY);
    CREATE TABLE gates (event_id TEXT PRIMARY KEY, deployment TEXT NOT NULL, request TEXT NOT NULL,
      decision TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL);
    CREATE TABLE execution_claims (event_id TEXT PRIMARY KEY, claimed_at TEXT NOT NULL, expires_at TEXT NOT NULL);
    CREATE INDEX execution_claims_by_time ON execution_claims(claimed_at);
    CREATE TABLE events (id TEXT PRIMARY KEY, received_at TEXT NOT NULL, payload TEXT NOT NULL, result TEXT NOT NULL);
    CREATE TABLE findings (event_id TEXT PRIMARY KEY, status TEXT NOT NULL);
    CREATE TABLE safety_incidents (id INTEGER PRIMARY KEY, deployment TEXT NOT NULL, status TEXT NOT NULL, opened_at TEXT NOT NULL);
    CREATE TABLE advisories (id INTEGER PRIMARY KEY, event_id TEXT NOT NULL, deployment TEXT NOT NULL,
      assessor TEXT NOT NULL, assessor_version TEXT NOT NULL, risk TEXT NOT NULL);
    CREATE TABLE runtime_signals (id TEXT PRIMARY KEY, deployment TEXT NOT NULL, drill INTEGER NOT NULL);
    CREATE TABLE runtime_responses (signal_id TEXT NOT NULL, status TEXT NOT NULL);
    CREATE TABLE agent_runs (id TEXT PRIMARY KEY, parent_id TEXT, deployment TEXT NOT NULL, agent TEXT NOT NULL,
      version INTEGER NOT NULL, max_claims INTEGER, closed_at TEXT);
    CREATE TABLE agent_revisions (deployment TEXT NOT NULL, agent TEXT NOT NULL, version INTEGER NOT NULL, max_claims INTEGER);
  `);
  db.exec(reportingIndexes);
  db.releaseStartupLock?.();
  return { db, sql: statement => db.prepare(statement) };
}

// A small seeded generator keeps a failure reproducible.
function randomRecords(seed) {
  let state = seed;
  const random = limit => { state = (state * 48271) % 2147483647; return state % limit; };
  const pick = values => values[random(values.length)];
  const records = [];
  for (let index = 0; index < 300; index++) {
    const deployment = pick(['alpha', 'beta', 'unregistered']);
    // Between 40 days ago and one hour after the snapshot.
    const gateAge = random(40 * 1440) - 60;
    const record = { id: 'attempt-' + random(1e9) + '-' + index, deployment, action: pick(['pay', 'read', 'send']) };
    if (random(10)) record.gate = { at: ago(gateAge), decision: random(5) ? 'allow' : 'deny',
      reason: pick(['Action approval was revoked', 'Deployment paused']) };
    if (record.gate?.decision === 'allow' && random(4)) record.claim = { at: ago(gateAge - random(3)), expires: ago(gateAge - 3) };
    if (record.claim ? random(4) : !random(3)) {
      record.event = { at: ago(gateAge - random(90)), result: 'passed', deployment };
      // Canary records these as failed: a report that contradicts its gate, or has a gate and no claim.
      if (record.gate && !random(4)) record.event = { ...record.event, result: 'failed', deployment: pick(['alpha', 'beta', null]) };
      else if (record.gate && !record.claim) record.event.result = 'failed';
      else if (!record.gate) Object.assign(record.event, { result: pick(['passed', 'failed', 'unassessed']), deployment: pick([deployment, null]) });
    }
    records.push(record);
  }
  return records;
}

function load({ db, sql }, records) {
  for (const deployment of ['alpha', 'beta', 'idle']) sql('INSERT INTO scaling_policies VALUES (?)').run(deployment);
  db.exec('BEGIN IMMEDIATE');
  for (const { id, deployment, action, gate, claim, event } of records) {
    if (gate) sql('INSERT INTO gates VALUES (?, ?, ?, ?, ?, ?)').run(id, deployment, JSON.stringify({ action }), gate.decision, gate.reason, gate.at);
    if (claim) sql('INSERT INTO execution_claims VALUES (?, ?, ?)').run(id, claim.at, claim.expires);
    if (event) {
      sql('INSERT INTO events VALUES (?, ?, ?, ?)').run(id, event.at,
        JSON.stringify(event.deployment ? { id, deployment: event.deployment } : { id }), event.result);
    }
  }
  db.exec('COMMIT');
}

function expectedMetrics(records, days) {
  const since = ago(days * 1440);
  const inside = at => at >= since && at <= now;
  const rows = new Map();
  const row = name => {
    const key = ['alpha', 'beta', 'idle'].includes(name) ? name : null;
    if (!rows.has(key)) rows.set(key, { gates: { requests: 0, allowed: 0, denied: 0, claimed: 0, reported: 0, unreported: 0 },
      outcomes: { received: 0, passed: 0, failed: 0, unassessed: 0 } });
    return rows.get(key);
  };
  for (const name of ['alpha', 'beta', 'idle']) row(name);
  for (const { deployment, gate, claim, event } of records) {
    if (gate && inside(gate.at)) {
      const { gates } = row(deployment);
      gates.requests++;
      gates[gate.decision === 'allow' ? 'allowed' : 'denied']++;
      if (claim && claim.at <= now) {
        gates.claimed++;
        gates[event && event.at <= now ? 'reported' : 'unreported']++;
      }
    }
    if (event && inside(event.at)) {
      const { outcomes } = row(gate && gate.at <= now ? deployment : event.deployment);
      outcomes.received++;
      outcomes[event.result]++;
    }
  }
  return Object.fromEntries([...rows].map(([name, value]) => [name, value]));
}

test('metrics, overdue outcomes, revoked approvals and observed actions match a plain count', t => {
  for (const seed of onPostgres ? [7, 21] : [7, 21, 99, 1234, 5150]) {
    const database = openReporting(t);
    const { db, sql } = database;
    const records = randomRecords(seed);
    load(database, records);

    for (const days of [1, 7, 30]) {
      const { deployments } = assuranceMetrics({ sql, compliance: [], days, now });
      const actual = Object.fromEntries(deployments.map(({ deployment, gates, outcomes }) => [deployment, { gates, outcomes }]));
      assert.deepEqual(actual, expectedMetrics(records, days), `seed ${seed}, ${days} days`);
    }

    const { signals } = monitoringSnapshot({ sql, policies: [], incidents: [], requirements: [], asOf: now });
    for (const deployment of ['alpha', 'beta', 'unregistered']) {
      const overdue = records.filter(item => item.deployment === deployment && item.claim && !item.event && item.claim.expires <= ago(5));
      const signal = signals.find(item => item.kind === 'outcome_overdue' && item.deployment === deployment);
      assert.equal(signal?.detail, overdue.length ? overdue.length + ' claimed action(s) without a reported outcome. Oldest claim expired ' +
        overdue.map(item => item.claim.expires).sort()[0] + '.' : undefined);
    }
    for (const deployment of ['alpha', 'beta']) {
      const revoked = records.filter(({ deployment: name, gate }) => name === deployment && gate?.decision === 'deny' &&
        gate.reason === 'Action approval was revoked' && gate.at >= ago(1440));
      const signal = signals.find(item => item.kind === 'revoked_approval_use' && item.deployment === deployment);
      assert.equal(signal ? Number.parseInt(signal.detail, 10) : 0, revoked.length);
    }

    const perimeter = enterprisePerimeter({ db, sql, now: () => now });
    const observed = perimeter.view().gaps.unmapped_observed_actions;
    const recent = records.filter(({ gate }) => gate && gate.at >= ago(30 * 1440));
    assert.deepEqual(observed, ['pay', 'read', 'send'].map(action => {
      const mine = recent.filter(item => item.action === action).map(item => item.gate.at).sort();
      return { action, gates: mine.length, last_at: mine.at(-1) };
    }));
  }
});

test('reporting on an empty database returns no activity', t => {
  const { db, sql } = openReporting(t);
  assert.deepEqual(assuranceMetrics({ sql, compliance: [], now }).deployments, []);
  assert.equal(monitoringSnapshot({ sql, policies: [], incidents: [], requirements: [], asOf: now }).total, 0);
  assert.deepEqual(enterprisePerimeter({ db, sql, now: () => now }).view().gaps.unmapped_observed_actions, []);
});

test('reporting queries never scan the gate, claim or event tables', { skip: onPostgres && 'reads SQLite query plans' }, t => {
  const { db } = openReporting(t);
  const plans = [];
  const sql = statement => {
    const prepared = db.prepare(statement);
    return { all: (...values) => {
      for (const { detail } of db.prepare('EXPLAIN QUERY PLAN ' + statement).all(...values)) plans.push([detail, statement]);
      return prepared.all(...values);
    }, get: (...values) => prepared.get(...values) };
  };
  const perimeter = enterprisePerimeter({ db, sql, now: () => now });
  plans.length = 0;
  assuranceMetrics({ sql, compliance: [], now });
  monitoringSnapshot({ sql, policies: [], incidents: [], requirements: [], asOf: now });
  perimeter.view();
  assert.ok(plans.length > 10);
  const scans = plans.filter(([detail]) => /^SCAN (gates|execution_claims|events)\b/.test(detail) && !/USING COVERING INDEX/.test(detail));
  assert.deepEqual(scans, []);
  const outcomes = plans.find(([detail]) => /events_deployment_reporting/.test(detail));
  assert.match(outcomes?.[0] ?? '', /SEARCH events USING COVERING INDEX/, 'the indexed expression must match the query');
});
